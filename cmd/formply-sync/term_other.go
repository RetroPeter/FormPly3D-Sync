//go:build !linux

package main

// hideInput is only implemented for Linux (the container); elsewhere the input stays visible.
func hideInput() func() { return nil }
