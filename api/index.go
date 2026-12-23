package handler

import (
	"context"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/ductuanxt2/project/internal/api"
	"github.com/ductuanxt2/project/internal/db"
)

var (
	once     sync.Once
	rootMux  http.Handler
	initErr  error
)

func initHandler() {
	ctx := context.Background()
	dsn := os.Getenv("DATABASE_URL")
	secret := os.Getenv("SESSION_SIGNING_SECRET")
	masterKeyB64 := os.Getenv("VAULT_MASTER_KEY")

	masterKey, err := api.DecodeMasterKey(masterKeyB64)
	if err != nil {
		initErr = err
		return
	}
	tokens, err := api.NewTokenManager(secret, 24*time.Hour)
	if err != nil {
		initErr = err
		return
	}
	store, err := db.NewStore(ctx, dsn)
	if err != nil {
		initErr = err
		return
	}
	srv := api.NewServer(store, tokens, masterKey)
	rootMux = srv.Routes()
}

func Handler(w http.ResponseWriter, r *http.Request) {
	once.Do(initHandler)
	if initErr != nil {
		http.Error(w, `{"error":"server misconfigured"}`, http.StatusInternalServerError)
		return
	}
	rootMux.ServeHTTP(w, r)
}