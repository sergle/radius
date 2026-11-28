package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/sergle/radius/v2"
)

func main() {
	dictPath := flag.String("dict", os.Getenv("RADIUS_DICT"), "Path to additional vendor dictionary file (optional)")
	addr := flag.String("addr", "127.0.0.1:1812", "Address to listen on")
	secretFile := flag.String("secret-file", "", "File with the RADIUS shared secret (default: $RADIUS_SECRET)")
	flag.Parse()
	secret := readSecret(*secretFile)

	dict := radius.NewDictionary()
	if err := dict.LoadBuiltin(); err != nil {
		log.Fatalf("Failed to load built-in dictionary: %v", err)
	}
	if *dictPath != "" {
		if err := dict.LoadFile(*dictPath); err != nil {
			log.Fatalf("Failed to load dictionary from %s: %v", *dictPath, err)
		}
		log.Printf("Loaded dictionary from %s", *dictPath)
	}
	radius.SetDefaultDictionary(dict) // used by StringMasked

	// Pre-resolve a reusable reply template: Reply-Message + Cisco h323-remote-address VSA.
	// Fill() only populates as many slots as values provided, so single-value calls
	// (AccessAccept/Reject) only set Reply-Message; two-value calls (DisconnectAccept) set both
	// and fail without a dictionary that has the Cisco VSA (-dict).
	replyTemplate, err := dict.CreateRequestTemplate(radius.AccessAccept, "Reply-Message")
	if err != nil {
		log.Printf("Warning: Reply-Message template failed: %v", err)
	}
	if err := replyTemplate.AddVSAAttribute(dict, "Cisco", "h323-remote-address"); err != nil {
		log.Printf("Warning: Cisco VSA template failed: %v", err)
	}

	var cnt atomic.Int64

	// Create the handler as a closure to keep it clean and avoid struct clutter
	handler := radius.HandlerFunc(func(ctx context.Context, request *radius.Packet) *radius.Packet {
		count := cnt.Add(1)
		// String and DecodeAVPValue decrypt passwords and keys; log the masked forms.
		log.Printf("[%d] [Authenticate] %s\n", count, request.StringMasked())

		request.EachAVP(func(avp radius.AVP) bool {
			attrName := dict.GetAttributeName(avp.Type)
			attrType := dict.GetAttributeType(attrName)
			log.Printf("  AVP: name=%s type=%s value=%v\n", attrName, attrType, dict.DecodeAVPValueMasked(request, avp))
			return true
		})

		switch request.Code {
		case radius.AccessRequest:
			if request.GetUsername() == "a" && request.GetPassword() == "a" {
				npac := request.ReplyAccept()
				if err := replyTemplate.Fill(npac, "Authentication successful"); err != nil {
					log.Printf("[%d] [WRN] reply template: %v", count, err)
				}
				return npac
			}
			npac := request.ReplyReject()
			if err := replyTemplate.Fill(npac, "Authentication failed"); err != nil {
				log.Printf("[%d] [WRN] reply template: %v", count, err)
			}
			return npac
		case radius.AccountingRequest:
			return request.ReplyAccountingResponse()
		case radius.DisconnectRequest:
			npac := request.ReplyDisconnectAccept()
			if err := replyTemplate.Fill(npac, "Session disconnected", "10.20.30.41"); err != nil {
				log.Printf("[%d] [WRN] reply template: %v", count, err)
			}
			log.Printf("[%d] Reply: %s\n", count, npac.StringMasked())
			return npac
		default:
			log.Printf("[%d] [WRN] Received unknown packet code: %d\n", count, request.Code)
			return nil
		}
	})

	s := radius.NewServer(*addr, secret, handler)

	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGINT, syscall.SIGTERM)
	errChan := make(chan error)

	go func() {
		log.Printf("Starting RADIUS server on %s ...", *addr)
		err := s.ListenAndServe()
		if err != nil && !errors.Is(err, radius.ErrServerStopped) {
			errChan <- err
		}
	}()

	select {
	case sig := <-signalChan:
		log.Printf("Received signal %v, stopping server...", sig)
		s.Stop()
	case err := <-errChan:
		log.Fatalf("Server error: %v", err)
	}
}

// readSecret returns the shared secret from file, else $RADIUS_SECRET. It's not a
// flag, so it stays out of ps output and shell history, and has no default.
func readSecret(file string) string {
	s := os.Getenv("RADIUS_SECRET")
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			log.Fatalf("Failed to read secret: %v", err)
		}
		s = strings.TrimSpace(string(b))
	}
	if s == "" {
		log.Fatal("Set RADIUS_SECRET or -secret-file")
	}
	return s
}
