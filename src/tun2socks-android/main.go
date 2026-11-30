package main

/*
#include <stdint.h>
*/
import "C"

import (
	"fmt"
	"sync"

	"github.com/xjasonlyu/tun2socks/v2/engine"
)

var engineMu sync.Mutex
var running bool

func validStartArguments(fd, socksPort int) bool {
	return fd >= 0 && socksPort >= 1 && socksPort <= 65535
}

//export StartTun2Socks
func StartTun2Socks(fd C.int, socksPort C.int) C.int {
	engineMu.Lock()
	defer engineMu.Unlock()

	if running {
		return -2
	}
	if !validStartArguments(int(fd), int(socksPort)) {
		return -1
	}

	engine.Insert(&engine.Key{
		Device:   fmt.Sprintf("fd://%d", int(fd)),
		Proxy:    fmt.Sprintf("socks5://127.0.0.1:%d", int(socksPort)),
		MTU:      1500,
		LogLevel: "error",
	})
	if err := engine.Start(); err != nil {
		_ = engine.Stop()
		return -3
	}
	running = true
	return 0
}

//export StopTun2Socks
func StopTun2Socks() C.int {
	engineMu.Lock()
	defer engineMu.Unlock()

	if !running {
		return 0
	}
	if err := engine.Stop(); err != nil {
		return -1
	}
	running = false
	return 0
}

func main() {}
