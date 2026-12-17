// Command acquiesce is an end-to-end encrypted terminal chat for a local
// network.
//
//	acquiesce server [--listen 0.0.0.0:7777] [--key server.key]
//	acquiesce client --server 10.0.0.5:7777 [--compact] [--no-store]
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"

	"github.com/0b00101010/acquiesce/internal/identity"
	"github.com/0b00101010/acquiesce/internal/server"
	"github.com/0b00101010/acquiesce/internal/store"
	"github.com/0b00101010/acquiesce/internal/tui"
	"github.com/0b00101010/acquiesce/internal/wire"
)

const defaultPort = "7777"

func usage() {
	fmt.Fprint(os.Stderr, `acquiesce - end-to-end encrypted terminal chat

usage:
  acquiesce server [--listen 0.0.0.0:7777] [--key server.key]
  acquiesce client --server <ip>[:7777] [--compact] [--no-store]
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "server":
		runServer(os.Args[2:])
	case "client":
		runClient(os.Args[2:])
	default:
		usage()
	}
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	listen := fs.String("listen", "0.0.0.0:"+defaultPort, "address to listen on")
	keyPath := fs.String("key", "server.key", "server key file (created on first run)")
	fs.Parse(args)

	logger := log.New(os.Stderr, "acquiesce: ", log.LstdFlags)
	key, created, err := wire.LoadOrCreateServerKey(*keyPath)
	if err != nil {
		logger.Fatal(err)
	}
	if created {
		logger.Printf("created new server key %s", *keyPath)
	}
	logger.Printf("server fingerprint %s", identity.PrettyFP(key.Public))
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Fatal(err)
	}
	logger.Printf("listening on %s", l.Addr())
	if err := server.New(key, logger).Serve(l); err != nil {
		logger.Fatal(err)
	}
}

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	addr := fs.String("server", "", "server address, ip[:port]")
	compact := fs.Bool("compact", false, "start in the compact one-line view (toggle with Ctrl+L)")
	noStore := fs.Bool("no-store", false, "write nothing to disk: remember server and peer keys only for this session")
	fs.Parse(args)
	if *addr == "" {
		fmt.Fprintln(os.Stderr, "--server is required")
		usage()
	}
	if _, _, err := net.SplitHostPort(*addr); err != nil {
		*addr = net.JoinHostPort(*addr, defaultPort)
	}

	var peersPath, serversPath, notice string
	if !*noStore {
		dir, err := os.UserConfigDir()
		if err != nil {
			log.Fatal(err)
		}
		dir = filepath.Join(dir, "acquiesce")
		peersPath = filepath.Join(dir, "known_peers")
		serversPath = filepath.Join(dir, "known_servers")
		notice = "trusted public keys are kept in " + dir + " (no secrets). --no-store to disable."
	} else {
		notice = "--no-store: keys are trusted for this session only; verify fingerprints with /fp."
	}
	peers, err := store.Open(peersPath)
	if err != nil {
		log.Fatal(err)
	}
	servers, err := store.Open(serversPath)
	if err != nil {
		log.Fatal(err)
	}
	err = tui.Run(tui.Config{Server: *addr, Compact: *compact, Servers: servers, Peers: peers,
		KDF: identity.DefaultKDF, StoreNotice: notice, NoStore: *noStore})
	if err != nil {
		log.Fatal(err)
	}
}
