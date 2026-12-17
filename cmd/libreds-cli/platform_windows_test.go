package main

import (
	"strings"
	"testing"
)

func TestAutostartScript(t *testing.T) {
	got := autostartScript(`C:\Outils\libreds-cli.exe`)
	if !strings.HasPrefix(got, "@echo off\r\n") || !strings.HasSuffix(got, "if errorlevel 1 pause\r\n") {
		t.Fatalf("script:\n%s", got)
	}
	if !strings.Contains(got, "\"C:\\Outils\\libreds-cli.exe\" ssh login --if-needed\r\n") {
		t.Fatalf("command missing:\n%s", got)
	}
	if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\n") {
		t.Fatal("bare LF in a .cmd file")
	}
}
