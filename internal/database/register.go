package database

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/tomk33/areca/internal/identity"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type DeviceRegister struct {
	ArecaIP    string `json:"arecaip"` // Areca IP for each device on the overlay network
	Username   string `json:"username"`
	DeviceName string `json:"deviceName"`
	PublicKey  string `json:"publicKey"`
}

func RegisterDevice(id identity.Identity, device *LocalDevice, accountID string) error {
	// Asking user for details of device
	rdr := bufio.NewReader(os.Stdin)

	fmt.Print("Enter your username: ")
	username, _ := rdr.ReadString('\n')

	fmt.Print("Enter device name: ")
	deviceName, _ := rdr.ReadString('\n')

	if username == "" || deviceName == "" {
		return fmt.Errorf("username and device name cannot be empty")
	}

	username = strings.TrimSpace(username) // neatened input
	deviceName = strings.TrimSpace(deviceName)

	publicKey, err := id.PublicKey()
	if err != nil {
		return err
	}

	newDevice := DeviceRegister{
		ArecaIP:    device.ArecaIP,
		Username:   username,
		DeviceName: deviceName,
		PublicKey:  string(publicKey),
	}

	// Update current device's username and device name with inputted
	device.Username = username
	device.DeviceName = deviceName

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
	filter := bson.M{"account_id": accountID}
	update := bson.M{
		"$push": bson.M{"devices": newDevice},
	}

	result, err := coll.UpdateOne(context.TODO(), filter, update)
	if err != nil {
		return fmt.Errorf("Database error during update: %w", err)
	}

	if result.MatchedCount == 0 {
		return fmt.Errorf("User %s not found in database", username)
	}

	// ------------------
	// Local file syncing
	// ------------------
	localData, err := json.MarshalIndent(device, "", "    ")
	if err != nil {
		return err
	}

	cfgDir, err := os.UserConfigDir()

	deviceDir := filepath.Join(cfgDir, "Areca", "db")

	if err := os.MkdirAll(deviceDir, 0700); err != nil {
		return fmt.Errorf("Failed to create config directory: %w", err)
	}

	devicePath := filepath.Join(deviceDir, "device.json")
	if err := os.WriteFile(devicePath, localData, 0600); err != nil {
		return fmt.Errorf("Failed to write device.json: %w", err)
	}

	log.Printf("Successfully registered device %s for user %s", deviceName, username)
	fmt.Println("Registration fully complete.\nMoving to app...")
	return nil
}
