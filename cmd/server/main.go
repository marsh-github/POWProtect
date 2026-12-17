package main

import (
	"log"
	"marsh-github/POWProtect/internal/proxy"
)

func main() {
	log.Println("Starting proxy server...")
	startError := proxy.Start()
	if startError != nil {
		log.Fatal("Failed to start proxy server:", startError)
	}
}
