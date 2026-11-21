package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"scanova/backend/internal/githubintegration"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: DEPSCOPE_GITHUB_TOKEN=<token> go run ./cmd/m7-github-connect OWNER/REPO")
		os.Exit(2)
	}
	client, err := githubintegration.New(os.Getenv("DEPSCOPE_GITHUB_TOKEN"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "GitHub connection: token is missing or invalid")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	connection, err := client.Connect(ctx, os.Args[1])
	if err != nil {
		switch {
		case errors.Is(err, githubintegration.ErrInvalidRepository):
			fmt.Fprintln(os.Stderr, "GitHub connection: invalid repository name")
		default:
			// Errors are deliberately sanitized by the client layer.
			fmt.Fprintln(os.Stderr, "GitHub connection:", err)
		}
		os.Exit(1)
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if err := out.Encode(connection); err != nil {
		fmt.Fprintln(os.Stderr, "GitHub connection: unable to write result")
		os.Exit(1)
	}
}
