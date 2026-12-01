package main

import (
	"context"
	"os/exec"
)

func run(ctx context.Context, host string) {
	// ruleid: go-exec-shell-dynamic
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	// ruleid: go-exec-shell-dynamic
	exec.CommandContext(ctx, "bash", "-c", host).Run()
	// ok: go-exec-shell-dynamic
	exec.Command("sh", "-c", "uptime").Run()
	// ok: go-exec-shell-dynamic
	exec.Command("ping", "-c", "1", host).Run()
}
