// Command formply-sync-cli is a small reference client for FormPly3D Sync.
// It syncs a folder end-to-end encrypted, the same way the apps do.
//
//	formply-sync-cli login  --server https://nas.local:9090 --pin sha256:... --user peter --device "Laptop" [--channel vault]
//	formply-sync-cli sync   <folder>            one sync run ([--delete-many]: more than half may go)
//	formply-sync-cli watch  <folder>            sync now and on every remote change
//	formply-sync-cli ls | devices | logout | info
//
// Secrets: FORMPLY_PASSWORD (account password, only for login) and
// FORMPLY_PASSPHRASE (sync passphrase); otherwise they are read from stdin.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/RetroPeter/FormPly3D-Sync/pkg/client"
	"github.com/RetroPeter/FormPly3D-Sync/pkg/e2ee"
	"github.com/RetroPeter/FormPly3D-Sync/pkg/syncer"
)

type config struct {
	Server string `json:"server"`
	Pin    string `json:"pin,omitempty"`
	Token  string `json:"token"`
	User   string `json:"user"`
	Salt   string `json:"e2e_salt"`
	// Channel: "design" (FormPly3D, default) or "vault" (FormPly3D Vault)
	Channel string `json:"channel,omitempty"`
}

func configPath() string {
	if p := os.Getenv("FORMPLY_CLI_CONFIG"); p != "" {
		return p
	}
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "formply-sync-cli", "config.json")
}

func loadConfig() config {
	var c config
	b, err := os.ReadFile(configPath())
	if err != nil {
		die("nicht angemeldet, zuerst 'formply-sync-cli login' ausführen")
	}
	if err := json.Unmarshal(b, &c); err != nil {
		die("config: %v", err)
	}
	return c
}

func saveConfig(c config) {
	p := configPath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		die("config: %v", err)
	}
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "formply-sync-cli: "+format+"\n", a...)
	os.Exit(1)
}

var stdin = bufio.NewReader(os.Stdin)

func secret(envName, prompt string) string {
	if v := os.Getenv(envName); v != "" {
		return v
	}
	fmt.Fprint(os.Stderr, prompt)
	line, _ := stdin.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

func connect(c config) *client.Client {
	cl, err := client.New(c.Server, c.Pin)
	if err != nil {
		die("%v", err)
	}
	cl.Token = c.Token
	cl.Channel = c.Channel
	return cl
}

// identify ends the program unless a FormPly3D Sync server answers.
func identify(ctx context.Context, cl *client.Client) {
	switch err := cl.Identify(ctx); {
	case errors.Is(err, client.ErrNotOurs):
		die("Dies ist kein FormPly3D Sync Server.")
	case err != nil:
		die("%v", err)
	}
}

// unlock derives the keys and checks (or on first use sets) the key check.
func unlock(ctx context.Context, cl *client.Client) *e2ee.Keys {
	identify(ctx, cl)
	acc, err := cl.Account(ctx)
	if err != nil {
		die("%v", err)
	}
	pass := secret("FORMPLY_PASSPHRASE", "Sync-Passphrase: ")
	k, err := e2ee.DeriveKeys(pass, acc.E2ESalt)
	if err != nil {
		die("%v", err)
	}
	if acc.KeyCheck == "" {
		if len(pass) < 12 {
			die("die Sync-Passphrase muss mindestens 12 Zeichen haben")
		}
		kc, err := k.KeyCheck()
		if err != nil {
			die("%v", err)
		}
		if err := cl.SetKeyCheck(ctx, kc); err != nil {
			die("%v", err)
		}
		fmt.Fprintln(os.Stderr, "Sync-Passphrase für dieses Konto festgelegt. Ohne sie sind die Daten nicht wiederherstellbar.")
	} else if !k.VerifyKeyCheck(acc.KeyCheck) {
		die("falsche Sync-Passphrase")
	}
	return k
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch os.Args[1] {
	case "login":
		login(ctx, os.Args[2:])
	case "logout":
		cl := connect(loadConfig())
		identify(ctx, cl)
		if err := cl.Logout(ctx); err != nil {
			die("%v", err)
		}
		os.Remove(configPath())
		fmt.Println("Abgemeldet.")
	case "info":
		cl := connect(loadConfig())
		identify(ctx, cl)
		info, err := cl.Info(ctx)
		if err != nil {
			die("%v", err)
		}
		b, _ := json.MarshalIndent(info, "", "  ")
		fmt.Println(string(b))
	case "devices":
		devices(ctx)
	case "ls":
		ls(ctx)
	case "sync", "watch":
		if len(os.Args) == 4 && os.Args[3] == "--delete-many" {
			allowMassDelete = true
		} else if len(os.Args) != 3 {
			die("%s: Ordner angeben", os.Args[1])
		}
		run(ctx, os.Args[2], os.Args[1] == "watch")
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

const usage = `FormPly3D Sync – Kommandozeilen-Client

  formply-sync-cli login --server URL [--pin sha256:...] --user NAME [--device NAME]
  formply-sync-cli sync  ORDNER [--delete-many]
  formply-sync-cli watch ORDNER
  formply-sync-cli ls
  formply-sync-cli devices
  formply-sync-cli info
  formply-sync-cli logout
`

func login(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("login", flag.ExitOnError)
	server := fs.String("server", "", "server URL, e.g. https://nas.local:9090")
	pin := fs.String("pin", "", "certificate pin for self-signed servers (sha256:...)")
	user := fs.String("user", "", "account name")
	host, _ := os.Hostname()
	device := fs.String("device", host, "device name")
	channel := fs.String("channel", client.DefaultChannel, "channel to sync: design (FormPly3D) or vault (FormPly3D Vault)")
	fs.Parse(args)
	if *server == "" || *user == "" {
		die("login: --server und --user sind nötig")
	}
	cl, err := client.New(*server, *pin)
	if err != nil {
		die("%v", err)
	}
	if strings.HasPrefix(*server, "http://") {
		fmt.Fprintln(os.Stderr, "Hinweis: unverschlüsselte Verbindung (nur LAN-Modus). Inhalte bleiben Ende-zu-Ende-verschlüsselt, das Konto-Passwort nicht.")
	}
	cl.Channel, cl.App = *channel, "formply-sync-cli"
	identify(ctx, cl) // before anyone types a password
	pw := secret("FORMPLY_PASSWORD", "Passwort: ")
	acc, devID, err := cl.Login(ctx, *user, pw, *device)
	if err != nil {
		die("%v", err)
	}
	saveConfig(config{Server: cl.Base, Pin: *pin, Token: cl.Token, User: acc.Username, Salt: acc.E2ESalt, Channel: *channel})
	fmt.Printf("Angemeldet als %s, Gerät %s (%s).\n", acc.Username, *device, devID)
}

func devices(ctx context.Context) {
	c := loadConfig()
	cl := connect(c)
	identify(ctx, cl)
	var out struct {
		Devices []struct {
			ID, Name string
			LastSeen time.Time `json:"last_seen"`
		} `json:"devices"`
		Current string `json:"current"`
	}
	resp, err := cl.HTTP.Do(mustReq(ctx, cl, "/api/v1/devices"))
	if err != nil {
		die("%v", err)
	}
	defer resp.Body.Close()
	json.NewDecoder(resp.Body).Decode(&out)
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "GERÄT\tID\tZULETZT")
	for _, d := range out.Devices {
		mark := ""
		if d.ID == out.Current {
			mark = " (dieses)"
		}
		fmt.Fprintf(tw, "%s%s\t%s\t%s\n", d.Name, mark, d.ID, d.LastSeen.Local().Format("2006-01-02 15:04"))
	}
	tw.Flush()
}

func mustReq(ctx context.Context, cl *client.Client, path string) *http.Request {
	req, err := http.NewRequestWithContext(ctx, "GET", cl.Base+path, nil)
	if err != nil {
		die("%v", err)
	}
	req.Header.Set("Authorization", "Bearer "+cl.Token)
	return req
}

func ls(ctx context.Context) {
	c := loadConfig()
	cl := connect(c)
	k := unlock(ctx, cl)
	items, _, err := cl.Changes(ctx, 0)
	if err != nil {
		die("%v", err)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PFAD\tGRÖSSE\tREV\tGEÄNDERT")
	for _, it := range items {
		if it.Deleted {
			continue
		}
		name := "(nicht lesbar)"
		if raw, err := k.DecryptMeta(it.ID, it.Meta); err == nil {
			var m syncer.Meta
			if json.Unmarshal(raw, &m) == nil {
				name = m.Path
			}
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\n", name, it.Size, it.Rev, it.UpdatedAt.Local().Format("2006-01-02 15:04"))
	}
	tw.Flush()
}

// allowMassDelete: "sync <ordner> --delete-many" deletes on the server what is gone here, however much.
var allowMassDelete bool

func run(ctx context.Context, dir string, watch bool) {
	c := loadConfig()
	cl := connect(c)
	k := unlock(ctx, cl)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		die("%v", err)
	}
	s := &syncer.Syncer{Dir: dir, C: cl, K: k, Log: func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) }, AllowMassDelete: allowMassDelete}
	once := func() {
		// another server may have taken the address since the last run
		err := cl.Identify(ctx)
		var rep syncer.Report
		if err == nil {
			rep, err = s.Sync(ctx)
		}
		if errors.Is(err, syncer.ErrMassDelete) {
			fmt.Fprintf(os.Stderr, "Abgebrochen: %v. Fehlen die Dateien mit Absicht, mit --delete-many erneut starten.\n", err)
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "Fehler: %v\n", err)
			return
		}
		fmt.Printf("%s Sync: %s\n", time.Now().Format("15:04:05"), rep)
	}
	once()
	if !watch {
		return
	}
	trigger := make(chan struct{}, 1)
	go func() {
		for ctx.Err() == nil {
			err := cl.Identify(ctx)
			if err == nil {
				err = cl.Events(ctx, func(e client.Event) {
					if e.Type == "change" {
						select {
						case trigger <- struct{}{}:
						default:
						}
					}
				})
			}
			if ctx.Err() == nil {
				if err != nil {
					fmt.Fprintf(os.Stderr, "Live-Verbindung unterbrochen (%v), neuer Versuch in 5 s\n", err)
				}
				time.Sleep(5 * time.Second)
				select {
				case trigger <- struct{}{}:
				default:
				}
			}
		}
	}()
	poll := time.NewTicker(30 * time.Second) // picks up local edits
	defer poll.Stop()
	fmt.Println("Beobachte Änderungen, Strg+C beendet.")
	for {
		select {
		case <-ctx.Done():
			return
		case <-trigger:
			time.Sleep(300 * time.Millisecond) // coalesce bursts
			once()
		case <-poll.C:
			once()
		}
	}
}
