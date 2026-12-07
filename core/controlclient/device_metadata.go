package controlclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/buzzmean/veliq/core/deviceinfo"
	"github.com/buzzmean/veliq/core/security"
)

type deviceMetadataCapability struct {
	Supported     bool `json:"supported"`
	Observability bool `json:"observability_v1"`
}

func (c *Client) SupportsDeviceMetadata(ctx context.Context) (bool, error) {
	out, err := c.probeDeviceMetadata(ctx, requestObservation{})
	return out.Supported, err
}

func (c *Client) probeDeviceMetadata(ctx context.Context, observation requestObservation) (deviceMetadataCapability, error) {
	raw, err := c.requestObserved(ctx, "GET", "/api/v1/device/details", nil, "", observation)
	if err != nil {
		return deviceMetadataCapability{}, err
	}
	// Preserve the legacy decision even if an intermediary or future server
	// emits a malformed optional observation field.
	var wire struct {
		Supported     bool            `json:"supported"`
		Observability json.RawMessage `json:"observability_v1"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return deviceMetadataCapability{}, err
	}
	out := deviceMetadataCapability{Supported: wire.Supported}
	if observation.failure != nil {
		_ = json.Unmarshal(wire.Observability, &out.Observability)
	}
	return out, nil
}

// DeviceMetadata обновляет только сведения об этом устройстве.
func (c *Client) DeviceMetadata(ctx context.Context, details deviceinfo.Details) error {
	_, err := c.postDeviceMetadata(ctx, details, nil)
	return err
}

func (c *Client) postDeviceMetadata(ctx context.Context, details deviceinfo.Details, header func(security.Proof) string) ([]byte, error) {
	if !details.Valid() || len(c.DeviceKey) != ed25519.PrivateKeySize {
		return nil, errors.New("DEVICE_DETAILS_INVALID")
	}
	proof, err := security.NewProof(c.DeviceID, details.Audience(), c.DeviceKey, time.Now())
	if err != nil {
		return nil, err
	}
	var obs requestObservation
	if header != nil {
		obs.header = header(proof)
	}
	return c.requestObserved(ctx, "POST", "/api/v1/device/details", deviceinfo.Request{Details: details, Proof: proof}, "", obs)
}
