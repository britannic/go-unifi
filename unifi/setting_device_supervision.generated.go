// Code generated from ace.jar fields *.json files
// DO NOT EDIT.

package unifi

import (
	"context"
	"encoding/json"
	"fmt"
)

// just to fix compile issues with the import
var (
	_ context.Context
	_ fmt.Formatter
	_ json.Marshaler
)

type SettingDeviceSupervision struct {
	ID     string `json:"_id,omitempty"`
	SiteID string `json:"site_id,omitempty"`

	Hidden   bool   `json:"attr_hidden,omitempty"`
	HiddenID string `json:"attr_hidden_id,omitempty"`
	NoDelete bool   `json:"attr_no_delete,omitempty"`
	NoEdit   bool   `json:"attr_no_edit,omitempty"`

	Key string `json:"key"`

	GlobalSupervisionEnabled bool `json:"global_supervision_enabled"`
	HeartbeatIntervalSeconds int  `json:"heartbeat_interval_seconds,omitempty"` // ^([6-9][0-9]|[1-2][0-9][0-9]|300)$
	PowerOffDurationSeconds  int  `json:"power_off_duration_seconds,omitempty"` // ^([6-9][0-9]|[1-9][0-9]{2}|[1-8][0-9]{3}|9000)$
	SilenceThresholdSeconds  int  `json:"silence_threshold_seconds,omitempty"`  // ^(300|[3-9][0-9][0-9]|[1-8][0-9]{3}|9000)$
}

func (dst *SettingDeviceSupervision) UnmarshalJSON(b []byte) error {
	type Alias SettingDeviceSupervision
	aux := &struct {
		HeartbeatIntervalSeconds emptyStringInt `json:"heartbeat_interval_seconds"`
		PowerOffDurationSeconds  emptyStringInt `json:"power_off_duration_seconds"`
		SilenceThresholdSeconds  emptyStringInt `json:"silence_threshold_seconds"`

		*Alias
	}{
		Alias: (*Alias)(dst),
	}

	err := json.Unmarshal(b, &aux)
	if err != nil {
		return fmt.Errorf("unable to unmarshal alias: %w", err)
	}
	dst.HeartbeatIntervalSeconds = int(aux.HeartbeatIntervalSeconds)
	dst.PowerOffDurationSeconds = int(aux.PowerOffDurationSeconds)
	dst.SilenceThresholdSeconds = int(aux.SilenceThresholdSeconds)

	return nil
}

func (c *Client) getSettingDeviceSupervision(ctx context.Context, site string) (*SettingDeviceSupervision, error) {
	var respBody struct {
		Meta meta                       `json:"meta"`
		Data []SettingDeviceSupervision `json:"data"`
	}

	err := c.do(ctx, "GET", fmt.Sprintf("s/%s/get/setting/device_supervision", site), nil, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	d := respBody.Data[0]
	return &d, nil
}

func (c *Client) updateSettingDeviceSupervision(ctx context.Context, site string, d *SettingDeviceSupervision) (*SettingDeviceSupervision, error) {
	var respBody struct {
		Meta meta                       `json:"meta"`
		Data []SettingDeviceSupervision `json:"data"`
	}

	d.Key = "device_supervision"
	err := c.do(ctx, "PUT", fmt.Sprintf("s/%s/set/setting/device_supervision", site), d, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	new := respBody.Data[0]

	return &new, nil
}
