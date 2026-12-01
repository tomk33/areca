package database

import (
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
)

type LocalDevice struct {
	ArecaIP    string `json:"arecaip"` // Areca IP for each device on the overlay network
	Username   string `json:"username"`
	DeviceName string `json:"deviceName"`
	Endpoint   string `json:"endpoint"` // Endpoint for device
}

const (
	ipPrefix  = "100.64"
	maxSuffix = 64 // Cap on number of devices allowed in network (4096 to be precise)
)

func LoadOrCreateDevice(accountUname string) (*LocalDevice, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}

	// Making db folder in app data folder
	dbDir := filepath.Join(cfgDir, "Areca", "db")
	err = os.MkdirAll(dbDir, 0700)
	if err != nil {
		return nil, err
	}

	// Reading device.json or creating if doesn't exist
	devicePath := filepath.Join(dbDir, "device.json")
	deviceData, err := os.ReadFile(devicePath)
	if err == nil {
		var device LocalDevice

		// Parse the data to the device structure
		err = json.Unmarshal(deviceData, &device)
		if err != nil {
			return nil, err
		}

		return &device, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}

	newArecaIP, err := GenerateNewIP(accountUname)
	if err != nil {
		return nil, err
	}

	device := &LocalDevice{ArecaIP: string(newArecaIP)}

	marshalledDeviceData, err := json.MarshalIndent(device, "", "    ")
	if err != nil {
		return nil, err
	}

	// Writing data to the device.json file
	err = os.WriteFile(devicePath, marshalledDeviceData, 0600)
	if err != nil {
		return nil, err
	}

	return device, nil
}

func GenerateNewIP(accountUname string) ([]byte, error) {
	user, isValid, err := GetOrValidateUser(accountUname)
	if err != nil {
		return nil, err
	}
	if !isValid {
		log.Fatal("No matching user found in database. Error in 'main.go' creation of user account")
	}

	// Build the set of taken IPs
	used := make(map[string]struct{}, len(user.Devices))
	for _, device := range user.Devices {
		used[device.ArecaIP] = struct{}{} // ArecaIP must be a string
	}

	for {
		ip1 := rand.IntN(maxSuffix) + 1
		ip2 := rand.IntN(maxSuffix) + 1

		guessIP := fmt.Sprintf("%s.%d.%d", ipPrefix, ip1, ip2)
		_, taken := used[guessIP]
		if !taken {
			return []byte(guessIP), nil
		}
	}
}
