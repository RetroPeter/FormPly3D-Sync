// Command formply-sync is the FormPly3D Sync server and its admin tool.
//
//	formply-sync serve                     start the server (configured by environment)
//	formply-sync user add [--admin] <name> create an account (password from stdin or FORMPLY_PASSWORD)
//	formply-sync user passwd <name>        change a password (signs out all devices)
//	formply-sync user admin <name> on|off  allow an account to manage accounts on the status page
//	formply-sync user list | delete <name> | reset-passphrase <name>
//	formply-sync device list [user] | revoke <device-id>
//	formply-sync tls fingerprint           print the pin of the server certificate
//	formply-sync healthcheck               exit 0 if the local server answers (for Docker)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/RetroPeter/FormPly3D-Sync/internal/netguard"
	"github.com/RetroPeter/FormPly3D-Sync/internal/server"
	"github.com/RetroPeter/FormPly3D-Sync/internal/store"
	"github.com/RetroPeter/FormPly3D-Sync/internal/tlsutil"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func dataDir() string { return env("FORMPLY_DATA", "/data") }

func openStore() (*store.Store, error) {
	iter, _ := strconv.Atoi(env("FORMPLY_PASSWORD_ITERATIONS", "600000"))
	keep, _ := strconv.Atoi(env("FORMPLY_KEEP_REVISIONS", "10"))
	ch := store.DefaultChannels(keep)
	v := ch["vault"]
	if n, err := strconv.Atoi(env("FORMPLY_VAULT_KEEP_REVISIONS", "3")); err == nil && n >= 1 {
		v.KeepRevisions = n
	}
	if n, err := strconv.Atoi(env("FORMPLY_VAULT_TRASH_DAYS", "60")); err == nil && n >= 0 {
		v.TrashDays = n
	}
	ch["vault"] = v
	return store.Open(dataDir(), store.Options{PasswordIterations: iter, KeepRevisions: keep, Channels: ch})
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "formply-sync: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}
	switch args[0] {
	case "serve":
		if err := serve(); err != nil {
			die("%v", err)
		}
	case "user":
		userCmd(args[1:])
	case "device":
		deviceCmd(args[1:])
	case "tls":
		tlsCmd(args[1:])
	case "healthcheck":
		healthcheck()
	case "version":
		fmt.Println(server.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		die("unknown command %q\n%s", args[0], usage)
	}
}

const usage = `FormPly3D Sync Server

Usage:
  formply-sync serve
  formply-sync user add [--admin] <name>    password: stdin or FORMPLY_PASSWORD
  formply-sync user passwd <name>
  formply-sync user admin <name> on|off
  formply-sync user list
  formply-sync user delete <name>
  formply-sync user reset-passphrase <name>
  formply-sync device list [user]
  formply-sync device revoke <device-id>
  formply-sync tls fingerprint
  formply-sync healthcheck
  formply-sync version

Environment (serve):
  FORMPLY_MODE            https | lan | proxy                     (default https)
  FORMPLY_LISTEN          listen address                          (default :9090)
  FORMPLY_DATA            data directory                          (default /data)
  FORMPLY_TLS_CERT/KEY    certificate files (https); empty = self-signed in $FORMPLY_DATA/tls
  FORMPLY_TLS_HOSTS       host names / IPs for the self-signed certificate, comma separated
  FORMPLY_ALLOWED_CIDRS   only these client networks (lan: default all private networks)
  FORMPLY_TRUSTED_PROXIES proxy addresses allowed in proxy mode   (default private networks)
  FORMPLY_MAX_BLOB_MB     largest file upload in MiB              (default 1024)
  FORMPLY_KEEP_REVISIONS  encrypted revisions kept per design     (default 10)
  FORMPLY_VAULT_KEEP_REVISIONS  revisions kept per Vault file     (default 3)
  FORMPLY_VAULT_TRASH_DAYS      days deleted Vault files stay restorable (default 60, 0 = off)
  FORMPLY_WEB             status page: lan | on | off             (default lan)
`

func serve() error {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mode, err := netguard.ParseMode(env("FORMPLY_MODE", "https"))
	if err != nil {
		return err
	}
	allowed, err := netguard.ParsePrefixes(env("FORMPLY_ALLOWED_CIDRS", ""))
	if err != nil {
		return fmt.Errorf("FORMPLY_ALLOWED_CIDRS: %w", err)
	}
	proxies, err := netguard.ParsePrefixes(env("FORMPLY_TRUSTED_PROXIES", ""))
	if err != nil {
		return fmt.Errorf("FORMPLY_TRUSTED_PROXIES: %w", err)
	}
	if mode == netguard.ModeLAN && len(allowed) == 0 {
		allowed = netguard.PrivateNets
	}
	if mode == netguard.ModeLAN {
		for _, p := range allowed {
			if !netguard.IsPrivate(p.Addr()) && !isCGNAT(p) {
				log.Warn("FORMPLY_ALLOWED_CIDRS contains a public network; in lan mode traffic is not encrypted by TLS", "cidr", p)
			}
		}
	}
	if len(proxies) == 0 {
		proxies = netguard.PrivateNets
	}
	maxMB, err := strconv.ParseInt(env("FORMPLY_MAX_BLOB_MB", "1024"), 10, 64)
	if err != nil || maxMB < 1 {
		return fmt.Errorf("FORMPLY_MAX_BLOB_MB must be a positive number")
	}
	listen := env("FORMPLY_LISTEN", ":9090")
	web := env("FORMPLY_WEB", "lan")
	if web != "lan" && web != "on" && web != "off" {
		return fmt.Errorf("FORMPLY_WEB must be lan, on or off")
	}

	st, err := openStore()
	if err != nil {
		return err
	}
	// the self-signed pin is shown on the status page too, so nobody has to dig in the log
	var tlsConf *tls.Config
	var rotate func() (string, error)
	pin := ""
	if mode == netguard.ModeHTTPS {
		hosts := strings.Split(env("FORMPLY_TLS_HOSTS", ""), ",")
		cert, self, err := tlsutil.LoadOrCreate(os.Getenv("FORMPLY_TLS_CERT"), os.Getenv("FORMPLY_TLS_KEY"), dataDir()+"/tls", hosts)
		if err != nil {
			return fmt.Errorf("TLS certificate: %w", err)
		}
		fp, _ := tlsutil.Fingerprint(cert)
		if self {
			pin = fp
			log.Info("using self-signed certificate; pin it in the apps", "fingerprint", fp)
		} else {
			log.Info("using provided certificate", "fingerprint", fp)
		}
		holder := tlsutil.NewHolder(cert)
		tlsConf = holder.Config()
		if self {
			rotate = func() (string, error) {
				c, err := tlsutil.Rotate(dataDir()+"/tls", hosts)
				if err != nil {
					return "", err
				}
				holder.Set(c)
				return tlsutil.Fingerprint(c)
			}
		}
	}
	guard := &netguard.Guard{Mode: mode, Allowed: allowed, TrustedProxies: proxies}
	h := server.New(st, server.Config{Guard: guard, MaxBlobBytes: maxMB << 20, Logger: log, HSTS: mode != netguard.ModeLAN, WebUI: web, Pin: pin, RotateTLS: rotate})
	srv := &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	if tlsConf != nil {
		srv.TLSConfig = tlsConf
		ln = tls.NewListener(ln, tlsConf)
	}
	if mode == netguard.ModeLAN {
		log.Warn("LAN mode: no TLS; only clients from these networks are accepted, designs stay end-to-end encrypted", "networks", fmt.Sprint(allowed))
	}
	log.Info("FormPly3D Sync started", "version", server.Version, "mode", mode, "listen", listen, "data", dataDir(), "users", len(st.Users()))
	if st.Admins() == 0 {
		log.Warn("no admin account yet: open the status page from the home network to set one up (or: formply-sync user add --admin <name>)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	flush := time.NewTicker(5 * time.Minute)
	defer flush.Stop()
	sweep := func() {
		if n, err := st.Sweep(time.Now()); err != nil {
			log.Error("trash sweep", "err", err)
		} else if n > 0 {
			log.Info("trash: expired items purged", "items", n)
		}
	}
	sweep()
	sweepT := time.NewTicker(time.Hour)
	defer sweepT.Stop()
	for {
		select {
		case err := <-errc:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-sweepT.C:
			sweep()
		case <-flush.C:
			if err := st.Flush(); err != nil {
				log.Error("flush", "err", err)
			}
		case <-ctx.Done():
			log.Info("shutting down")
			h.Shutdown()
			sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			srv.Shutdown(sctx)
			return st.Flush()
		}
	}
}

func isCGNAT(p netip.Prefix) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(p.Addr())
}

func readPassword(prompt string) string {
	if pw := os.Getenv("FORMPLY_PASSWORD"); pw != "" {
		return pw
	}
	fmt.Fprint(os.Stderr, prompt)
	restore := hideInput()
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if restore != nil {
		restore()
		fmt.Fprintln(os.Stderr)
	}
	if err != nil && line == "" {
		die("no password given (pipe it via stdin or set FORMPLY_PASSWORD)")
	}
	return strings.TrimRight(line, "\r\n")
}

func userCmd(args []string) {
	if len(args) == 0 {
		die("user: missing subcommand (add, passwd, admin, list, delete, reset-passphrase)")
	}
	st, err := openStore()
	if err != nil {
		die("%v", err)
	}
	admin := false
	if len(args) > 1 && args[0] == "add" && args[1] == "--admin" {
		admin = true
		args = append(args[:1], args[2:]...)
	}
	need := func() string {
		if len(args) < 2 {
			die("user %s: missing user name", args[0])
		}
		return args[1]
	}
	switch args[0] {
	case "add":
		name := need()
		u, err := st.AddUser(name, readPassword("Passwort für "+name+": "), admin)
		if err != nil {
			die("%v", err)
		}
		kind := "Konto"
		if u.Admin {
			kind = "Admin-Konto"
		}
		fmt.Printf("%s %s angelegt (%s).\n", kind, u.Name, u.ID)
	case "passwd":
		name := need()
		if err := st.SetPassword(name, readPassword("Neues Passwort für "+name+": ")); err != nil {
			die("%v", err)
		}
		fmt.Println("Passwort geändert, alle Geräte wurden abgemeldet.")
	case "admin":
		name := need()
		if len(args) != 3 || (args[2] != "on" && args[2] != "off") {
			die("user admin: use 'user admin <name> on' or 'off'")
		}
		if err := st.SetAdmin(name, args[2] == "on"); err != nil {
			die("%v", err)
		}
		if args[2] == "on" {
			fmt.Println(name + " darf jetzt Konten verwalten.")
		} else {
			fmt.Println(name + " darf keine Konten mehr verwalten.")
		}
	case "list":
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tID\tADMIN\tSYNC-PASSPHRASE\tERSTELLT")
		for _, u := range st.Users() {
			kc := "nicht gesetzt"
			if u.KeyCheck != "" {
				kc = "gesetzt"
			}
			adm := "–"
			if u.Admin {
				adm = "ja"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", u.Name, u.ID, adm, kc, u.CreatedAt.Format("2006-01-02"))
		}
		tw.Flush()
	case "delete":
		if err := st.DeleteUser(need()); err != nil {
			die("%v", err)
		}
		fmt.Println("Konto und alle Daten gelöscht.")
	case "reset-passphrase":
		if err := st.ResetKeyCheck(need()); err != nil {
			die("%v", err)
		}
		fmt.Println("Sync-Passphrase zurückgesetzt. Bereits verschlüsselte Designs bleiben ohne die alte Passphrase unlesbar.")
	default:
		die("user: unknown subcommand %q", args[0])
	}
}

func deviceCmd(args []string) {
	st, err := openStore()
	if err != nil {
		die("%v", err)
	}
	if len(args) == 0 || args[0] == "list" {
		filter := ""
		if len(args) > 1 {
			for _, u := range st.Users() {
				if strings.EqualFold(u.Name, args[1]) {
					filter = u.ID
				}
			}
			if filter == "" {
				die("no user %q", args[1])
			}
		}
		names := map[string]string{}
		for _, u := range st.Users() {
			names[u.ID] = u.Name
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "GERÄT\tID\tKONTO\tZULETZT")
		for _, d := range st.Devices(filter) {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", d.Name, d.ID, names[d.UserID], d.LastSeen.Local().Format("2006-01-02 15:04"))
		}
		tw.Flush()
		return
	}
	if args[0] == "revoke" && len(args) == 2 {
		if err := st.RevokeDevice("", args[1]); err != nil {
			die("%v", err)
		}
		fmt.Println("Gerät abgemeldet.")
		return
	}
	die("device: use 'list [user]' or 'revoke <device-id>'")
}

func tlsCmd(args []string) {
	if len(args) != 1 || args[0] != "fingerprint" {
		die("tls: use 'tls fingerprint'")
	}
	cert, err := tlsutil.LoadExisting(os.Getenv("FORMPLY_TLS_CERT"), os.Getenv("FORMPLY_TLS_KEY"), dataDir()+"/tls")
	if err != nil {
		die("kein Zertifikat gefunden (%v); den Server einmal im https-Modus starten", err)
	}
	fp, err := tlsutil.Fingerprint(cert)
	if err != nil {
		die("%v", err)
	}
	fmt.Println(fp)
}

func healthcheck() {
	mode, _ := netguard.ParseMode(env("FORMPLY_MODE", "https"))
	listen := env("FORMPLY_LISTEN", "")
	scheme, port := "http", "9090"
	if mode == netguard.ModeHTTPS {
		scheme = "https"
	}
	if listen != "" {
		if _, p, err := net.SplitHostPort(listen); err == nil {
			port = p
		}
	}
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		// Local loopback probe of our own server; the certificate may be self-signed.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
	}}
	req, _ := http.NewRequest("GET", scheme+"://127.0.0.1:"+port+"/api/v1/health", nil)
	if mode == netguard.ModeProxy {
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
	}
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		os.Exit(1)
	}
}
