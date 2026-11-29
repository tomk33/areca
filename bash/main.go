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
	"path/filepath"
	"time"

	// package imports
	"github.com/quic-go/quic-go"
	"github.com/tomk33/areca/internal/database"
	"github.com/tomk33/areca/internal/identity"
	"golang.org/x/sync/errgroup"

	// database imports
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// User represents a user account with multiple devices
type User struct {
	ID       string   `json:"_id"`      // MongoDB ID
	Username string   `json:"username"` // User's name/identifier
	Devices  []Device `json:"deviceid"` // List of devices owned by this user
}

// Device represents a device owned by a user
type Device struct {
	ID        string      `json:"deviceid"`   // Unique device identifier
	Name      string      `json:"devicename"` // Human-readable name
	PublicKey interface{} `json:"publickey"`  // Public key data (can be PEM string)
}

func main() {
	// Getting values from user entry (later implemented inside system and a user click on a device name)
	listenAddr := flag.String("listen", ":4433", "")
	peerAddr := flag.String("peer", "", "")
	peerDeviceID := flag.String("peer-id", "", "")

	flag.Parse()

	run(*listenAddr, *peerAddr, *peerDeviceID)
}

func run(listenAddr, peerAddr, peerDeviceID string) error {
	fmt.Println("Starting Areca...")

	// Load this devices persistent id
	id, err := identity.LoadOrCreate()
	if err != nil {
		return err
	}

	// Load or create the device's db info
	device, err := database.LoadOrCreateDevice()
	if err != nil {
		return err
	}

	// Register only if this device has not been registered yet
	if device.Username == "" {
		err = database.RegisterDevice(id, device)
		if err != nil {
			return err
		}
	}

	// Load and save the current database as a json
	dbLoadSave()

	// Create this devices TLS cert
	cert, err := id.TLSCertificate()
	if err != nil {
		return err
	}

	// Load the selected peer's public key
	peerKey, err := loadPeerPublicKey(peerDeviceID)
	if err != nil {
		return err
	}

	// Create the TLS configs
	serverTLS := createTLSCfg(cert, peerKey, true)
	clientTLS := createTLSCfg(cert, peerKey, false)

	quicCfg := &quic.Config{}

	// Create the UDP socket for incoming
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}
	defer udpConn.Close()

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

func dbLoadSave() error {
	rootDir, err := os.UserConfigDir()
	if err != nil {
		return err
	}

	usersDir := filepath.Join(rootDir, "Areca", "database")

	usersDirPath := filepath.Join(usersDir, "users.json")
	_, usersGetErr := os.Stat(usersDirPath)
	usersExists := usersGetErr == nil

	// Dir made if it doesn't exist
	if !usersExists {
		// Make directory
		err = os.MkdirAll(usersDir, 0700)
		if err != nil {
			return err
		}

		// Make blank json file for later writing of data
		newPath := filepath.Join(usersDir, "users.json")
		if err = os.WriteFile(newPath, []byte{}, 0600); err != nil {
			return err
		}
	}

	// When dir exists set path to users.json
	usersJsonPath := filepath.Join(usersDir, "users.json")

	var uri string

	// ----------------------------
	// ENTER DATABASE URI BELOW ...
	// ----------------------------
	if uri = os.Getenv("MONGODB_URI"); uri == "" {
		log.Fatal("You must set your 'MONGODB_URI' environment variable. See\n\t https://docs.mongodb.com/drivers/go/current/usage-examples/")
	}

	// Uses the SetServerAPIOptions() method to set the Stable API version to 1
	serverAPI := options.ServerAPI(options.ServerAPIVersion1)

	// Defines the options for the MongoDB client
	opts := options.Client().ApplyURI(uri).SetServerAPIOptions(serverAPI)

	// Creates a new client and connects to the server
	client, err := mongo.Connect(opts)

	if err != nil {
		panic(err)
	}
	defer func() {
		if err = client.Disconnect(context.TODO()); err != nil {
			panic(err)
		}
	}()

	coll := client.Database("arecadb").Collection("users")

	cursor, err := coll.Find(context.Background(), bson.D{})
	if err != nil {
		return err
	}
	defer cursor.Close(context.Background())

	var users []bson.M
	err = cursor.All(context.Background(), &users)
	if err != nil {
		return err
	}

	jsonData, err := json.Marshal(users)
	if err != nil {
		return err
	}

	if err = os.WriteFile(usersJsonPath, jsonData, 0600); err != nil {
		return err
	}

	return nil
}

func loadAndParseUsers() ([]User, error) {
	rootDir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}

	// Define the file path to read from
	usersJsonPath := filepath.Join(rootDir, "Areca", "database", "users.json")

	// Read the JSON file content
	data, err := os.ReadFile(usersJsonPath)
	if err != nil {
		return nil, fmt.Errorf("Failed to read json: %w", err)
	}

	var users []User
	err = json.Unmarshal(data, &users)
	if err != nil {
		return nil, fmt.Errorf("Failed to parse json: %w", err)
	}

	return users, nil
}

func loadPeerPublicKey(peerDeviceID string) ([]byte, error) {
	// Loading users.json and parsing into User struct
	users, err := loadAndParseUsers()
	if err != nil {
		return nil, err
	}

	var targetDevice *Device = nil

	for _, user := range users {
		for _, device := range user.Devices {
			if device.ID == peerDeviceID {
				targetDevice = &device
				break // Found the device
			}
		}
	}

	// Return device's public key
	if targetDevice != nil {
		return []byte(targetDevice.PublicKey.(string)), nil
	}

	// Return error if device not found
	return nil, fmt.Errorf("No user or device with ID: %s", peerDeviceID)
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
