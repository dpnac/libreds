package sso

import "testing"

func TestHydraDSN(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"postgres:///libreds?host=/var/run/postgresql", "postgres:///libreds?host=%2Fvar%2Frun%2Fpostgresql&search_path=hydra"},
		{"postgresql://u:p%40ss@db.example.test:5433/libreds?sslmode=require", "postgres://u:p%40ss@db.example.test:5433/libreds?search_path=hydra&sslmode=require"},
		{"host=/run/postgresql dbname=libreds user=libreds", "postgres://libreds@/libreds?host=%2Frun%2Fpostgresql&search_path=hydra"},
		{"host=db.example.test dbname=libreds user=libreds password='a b\\'c'", "postgres://libreds:a%20b%27c@/libreds?host=db.example.test&search_path=hydra"},
	} {
		got, err := HydraDSN(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("HydraDSN(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	if _, err := HydraDSN("host=x dbname='unterminated"); err == nil {
		t.Error("unterminated quote accepted")
	}
}
