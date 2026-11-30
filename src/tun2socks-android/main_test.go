package main

import "testing"

func TestValidStartArguments(t *testing.T) {
	tests := []struct {
		name string
		fd   int
		port int
		want bool
	}{
		{name: "valid", fd: 3, port: 10808, want: true},
		{name: "negative descriptor", fd: -1, port: 10808},
		{name: "zero port", fd: 3, port: 0},
		{name: "port too large", fd: 3, port: 65536},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validStartArguments(test.fd, test.port); got != test.want {
				t.Fatalf("validStartArguments(%d, %d) = %t, want %t",
					test.fd, test.port, got, test.want)
			}
		})
	}
}
