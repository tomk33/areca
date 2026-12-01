package main

import (
	// go imports
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	// package imports
	"github.com/quic-go/quic-go"
	"github.com/tomk33/areca/internal/database"
	"github.com/tomk33/areca/internal/identity"
	"github.com/tomk33/areca/internal/netinfo"
	"golang.org/x/sync/errgroup"
)

// User represents a user account with multiple devices
type User struct {
	ID              string   `bson:"account_id"`
	AccountUsername string   `bson:"account_uname"`
	Devices         []Device `bson:"devices"`
}

// Device represents a device owned by a user
type Device struct {
	ArecaIP   string      `json:"arecaip"`    // Areca IP for each device on the overlay network
	Name      string      `json:"devicename"` // Human-readable name
	PublicKey interface{} `json:"publickey"`  // Public key data (can be PEM string)
	Endpoint  string      `json:"endpoint"`   // Endpoint for device
}

func main() {
	// Getting values from user entry (later implemented inside system and a user click on a device name)
	listenAddr := flag.String("listen", ":4433", "")
	peerAddr := flag.String("peer", "", "")
	peerDeviceID := flag.String("peer-id", "", "")

	flag.Parse()

	advertise := flag.String("advertise", "",
		"public host or host:port peers dial; auto-detected when empty")

	if err := run(*listenAddr, *peerAddr, *peerDeviceID, *advertise); err != nil {
		log.Fatal(err)
	}
}

func run(listenAddr, peerAddr, peerDeviceID string, advertise string) error {
	fmt.Println("Starting Areca...")

	// Load this devices persistent id
	id, err := identity.LoadOrCreate()
	if err != nil {
		return err
	}

	// Asking user for details of account
	rdr := bufio.NewReader(os.Stdin)

	fmt.Print("Enter your account username: ")
	accountUname, _ := rdr.ReadString('\n')

	if accountUname == "" {
		return fmt.Errorf("Account username cannot be empty...")
	}

	accountUname = strings.TrimSpace(accountUname) // neatened input
	var accountID string

	userStruct, isValid, err := database.GetOrValidateUser(accountUname)
	if err != nil {
		return err
	}

	if isValid {
		accountID = userStruct.ID
	} else {
		// Generate a new user account ID
		newUUID, err := exec.Command("uuidgen").Output()
		if err != nil {
			log.Fatal(err)
		}

		// New User struct with ID and account username
		newUser := User{
			ID:              string(newUUID),
			AccountUsername: accountUname,
		}

		newUserData, err := json.MarshalIndent(newUser, "", "    ")
		if err != nil {
			return err
		}

		cfgDir, err := os.UserConfigDir()

		deviceDir := filepath.Join(cfgDir, "Areca", "database")

		if err := os.MkdirAll(deviceDir, 0700); err != nil {
			return fmt.Errorf("Failed to create config directory: %w", err)
		}

		devicePath := filepath.Join(deviceDir, "temp_user.json")
		if err := os.WriteFile(devicePath, newUserData, 0600); err != nil {
			return fmt.Errorf("Failed to write temp_user.json: %w", err)
		}

		// Load the temporary user struct and save to mongo
		database.DBUserAdd("database", "temp_user.json")
	}

	// Bind the UDP socket early so STUN can ask from the same socket
	// QUIC will later use
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	defer udpConn.Close()

	// User specified endpoint wins; otherwise ask STUN how we look outside
	endpoint := netinfo.AdvertisedHost(advertise, listenAddr)

	if advertise == "" {
		// CALL FUNC FOR STUN TO GET REAL IP AND PORT !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
	}

	// Load or create the device's db info, now carrying its endpoint
	device, err := database.LoadOrCreateDevice(accountUname)
	if err != nil {
		return err
	}
	// Set endpoint for device which will be added later to db
	device.Endpoint = endpoint

	// Register only if this device has not been registered yet
	if device.Username == "" {
		err = database.RegisterDevice(id, device, accountID)
		if err != nil {
			return err
		}
	}

	// Load the current database and save to mongo
	database.DBLoadSave("database", "user.json")

	// Create this devices TLS cert
	//
	// NEEDS ARGUMENT TO ARECA IP LATER ON !!!!!!!!!!!!!!!!!!!!!!!!!!!!!
	//
	cert, err := id.TLSCertificate()
	if err != nil {
		return err
	}

	// Load the selected peer's public key
	peerKey, err := database.LoadPeerPublicKey(peerDeviceID)
	if err != nil {
		return err
	}

	// Create the TLS configs
	serverTLS := createTLSCfg(cert, peerKey, true)
	clientTLS := createTLSCfg(cert, peerKey, false)

	quicCfg := &quic.Config{}

	// // Create the UDP socket for incoming
	// udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	// if err != nil {
	// 	return err
	// }

	// udpConn, err := net.ListenUDP("udp", udpAddr)
	// if err != nil {
	// 	return err
	// }
	// defer udpConn.Close()

	// Create the QUIC transport and listener
	tr := &quic.Transport{
		Conn: udpConn,
	}

	listener, err := tr.Listen(serverTLS, quicCfg)
	if err != nil {
		return err
	}
	defer listener.Close()

	fmt.Println("Listening on port: ", listenAddr)

	// Accept an incoming conn
	incoming := make(chan *quic.Conn, 1)
	acceptErrors := make(chan error, 1)

	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				acceptErrors <- err
				return
			}

			incoming <- conn
		}
	}()

	// --------------------------------------
	// Handling context for messaging service
	// --------------------------------------

	var conn *quic.Conn
	var isInitiator bool = false

	// Either make a conn or wait for one
	if peerAddr != "" {
		fmt.Println("Connecting to ", peerAddr)

		conn, err = quic.DialAddr(context.Background(), peerAddr, clientTLS, quicCfg)
		if err != nil {
			return err
		}

		isInitiator = true
		fmt.Println("Connected to peer ", peerAddr)
	} else {
		fmt.Println("Waiting for an incoming connection...")

		select {
		case conn = <-incoming:
			fmt.Println("Incoming connection from", conn.RemoteAddr())

		case err = <-acceptErrors:
			return err
		}
	}

	defer conn.CloseWithError(0, "Connetion closed")

	// Start the messaging session
	return runMessaging(conn, isInitiator)
}

func createTLSCfg(cert tls.Certificate, peerKey []byte, isServer bool) *tls.Config {
	// Configure the TLS cert based on either server of client
	tlsCfg := &tls.Config{
		// InsecureSkipVerify: true, // testing only
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		VerifyConnection: func(state tls.ConnectionState) error {
			return verifyPeer(state, peerKey)
		},
	}

	if isServer == true {
		tlsCfg.ClientAuth = tls.RequireAnyClientCert
	} else {
		tlsCfg.InsecureSkipVerify = true
	}

	return tlsCfg
}

// Checks that the presented cert belongs to the trusted device
func verifyPeer(state tls.ConnectionState, peerKey []byte) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("Peer did not present a certificate")
	}

	cert := state.PeerCertificates[0]

	// Checks that the cert is the expected public key
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, peerKey) {
		return errors.New("Verification error: Peer public key does not match trusted device")
	}

	/*
		Time is stored once and used relative to that to avoid any case where the switch between times may give 2 different times for before and after
	*/
	// Validates time currently to the signature's
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("Verification error: Peer certificate is expired or not yet valid")
	}

	// Ensures the cert can be used for digital signatures
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("Verification error: Peer certificate does not permit digital signatures")
	}

	// Verifies the certs self signature
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return fmt.Errorf("Verification error: Invalid peer certificate signature: %w", err)
	}

	return nil
}

func runMessaging(conn *quic.Conn, isInitiator bool) error {
	var stream *quic.Stream
	stream, err := openStream(conn, isInitiator)
	if err != nil {
		return fmt.Errorf("Could not open stream")
	}
	defer stream.Close()

	fmt.Println("Messaging session established.")
	fmt.Println("Type /quit to end the session.")

	errs, _ := errgroup.WithContext(context.Background())

	errs.Go(func() error {
		receiveMessages(stream)
		return nil
	})
	errs.Go(func() error {
		readAndSendInputMessage(stream)
		return nil
	})

	if err := errs.Wait(); err != nil {
		return err
	}

	return nil
}

func openStream(conn *quic.Conn, isInitiator bool) (*quic.Stream, error) {
	var stream *quic.Stream
	var err error

	// Deferred logging that always runs
	defer func() {
		if err != nil {
			log.Printf("Failed for initiator = %v: %v", isInitiator, err)
		}
	}()

	// Opens or accepts stream
	if isInitiator {
		stream, err = conn.OpenStreamSync(context.Background())
	} else {
		stream, err = conn.AcceptStream(context.Background())
	}

	if err != nil {
		return nil, err
	}

	log.Printf("Successful. Stream ID: %d, stream: %v", stream.StreamID(), stream)
	return stream, nil
}

func readAndSendInputMessage(w io.Writer) error {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		msg := scanner.Text()
		if msg == "/quit" {
			return fmt.Errorf("Session quit by user.")
		}
		_, err := fmt.Fprintln(w, msg)
		if err != nil {
			return err
		}
	}
	return scanner.Err()
}

// Continuously reads and prints the incoming messages from the peer
func receiveMessages(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fmt.Println("\nPeer:", scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	fmt.Println("Peer disconnected from chat.")
	return nil
}
