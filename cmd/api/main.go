package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ductuanxt2/project/internal/api"
	"github.com/ductuanxt2/project/internal/db"
)

func main() {
	ctx := context.Background()
	dsn := os.Getenv("DATABASE_URL")
	secret := os.Getenv("SESSION_SIGNING_SECRET")
	masterKeyB64 := os.Getenv("VAULT_MASTER_KEY")
	addr := os.Getenv("PORT")
	if addr == "" {
		addr = os.Getenv("HTTP_ADDR")
	}
	if addr == "" {
		addr = ":8080"
	}
	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}

	if dsn == "" || secret == "" || masterKeyB64 == "" {
		log.Fatal("DATABASE_URL, SESSION_SIGNING_SECRET, and VAULT_MASTER_KEY are required")
	}

	masterKey, err := api.DecodeMasterKey(masterKeyB64)
	if err != nil {
		log.Fatal(err)
	}

	tokens, err := api.NewTokenManager(secret, 24*time.Hour)
	if err != nil {
		log.Fatal(err)
	}

	store, err := db.NewStore(ctx, dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	srv := api.NewServer(store, tokens, masterKey)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Printf("listening on %s", addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}