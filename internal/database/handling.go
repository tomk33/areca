package database

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"

	// database imports
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MAYBE TRY util. TO GET THESE FROM main.go?????????????
type User struct {
	ID       string   `json:"_id"`      // MongoDB ID
	Username string   `json:"username"` // User's name/identifier
	Devices  []Device `json:"deviceid"` // List of devices owned by this user
}

// Device represents a device owned by a user
type Device struct {
	ArecaIP   string      `json:"arecaip"`    // Areca IP for each device on the overlay network
	Name      string      `json:"devicename"` // Human-readable name
	PublicKey interface{} `json:"publickey"`  // Public key data (can be PEM string)
}

func DBLoadSave() error {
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

func LoadAndParseUsers() ([]User, error) {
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

func LoadPeerPublicKey(peerDeviceID string) ([]byte, error) {
	// Loading users.json and parsing into User struct
	users, err := LoadAndParseUsers()
	if err != nil {
		return nil, err
	}

	var targetDevice *Device = nil

	for _, user := range users {
		for _, device := range user.Devices {
			if device.ArecaIP == peerDeviceID {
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

func GetOrValidateUser(accountUname string) (*User, bool, error) {
	// Loading users.json and parsing into User struct
	users, err := LoadAndParseUsers()
	if err != nil {
		return nil, false, err
	}

	var targetUser *User = nil

	for _, user := range users {
		if user.ID == accountUname {
			targetUser = &user
			break // User found so loop exited
		}
	}

	// Return user struct of user and true for verification
	if targetUser != nil {
		return targetUser, true, nil
	}

	// Return false for validation and error if user not found
	return nil, false, fmt.Errorf("No user with ID: %s", accountUname)
}
