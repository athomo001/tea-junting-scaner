package store_test

import (
	"context"
	"testing"
	"time"

	"tjscan/internal/domain"
)

func TestCacheGet_SinEntradaEsMiss(t *testing.T) {
	s := abrirStoreDePrueba(t)

	_, hit, err := s.CacheGet(context.Background(), "whois", "example.com")
	if err != nil {
		t.Fatalf("CacheGet: %v", err)
	}
	if hit {
		t.Error("se esperaba miss, hubo hit")
	}
}

func TestCacheSet_LuegoCacheGetEsHitConElMismoValue(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()

	entrada := domain.CacheEntry{
		Source:    "whois",
		CacheKey:  "example.com",
		Value:     []byte(`{"registrar":"GoDaddy.com, LLC"}`),
		FetchedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	if err := s.CacheSet(ctx, entrada); err != nil {
		t.Fatalf("CacheSet: %v", err)
	}

	recuperada, hit, err := s.CacheGet(ctx, "whois", "example.com")
	if err != nil {
		t.Fatalf("CacheGet: %v", err)
	}
	if !hit {
		t.Fatal("se esperaba hit")
	}
	if string(recuperada.Value) != `{"registrar":"GoDaddy.com, LLC"}` {
		t.Errorf("Value = %s, no coincide con lo guardado", recuperada.Value)
	}
}

func TestCacheGet_EntradaVencidaEsMiss(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()

	vencida := domain.CacheEntry{
		Source:    "crtsh",
		CacheKey:  "example.com",
		Value:     []byte(`[]`),
		FetchedAt: time.Now().UTC().Add(-2 * time.Hour),
		ExpiresAt: time.Now().UTC().Add(-1 * time.Hour), // ya vencida
	}
	if err := s.CacheSet(ctx, vencida); err != nil {
		t.Fatalf("CacheSet: %v", err)
	}

	_, hit, err := s.CacheGet(ctx, "crtsh", "example.com")
	if err != nil {
		t.Fatalf("CacheGet: %v", err)
	}
	if hit {
		t.Error("se esperaba miss por TTL vencido, hubo hit")
	}
}
