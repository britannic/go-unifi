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

type SettingTestAndCommit struct {
	ID     string `json:"_id,omitempty"`
	SiteID string `json:"site_id,omitempty"`

	Hidden   bool   `json:"attr_hidden,omitempty"`
	HiddenID string `json:"attr_hidden_id,omitempty"`
	NoDelete bool   `json:"attr_no_delete,omitempty"`
	NoEdit   bool   `json:"attr_no_edit,omitempty"`

	Key string `json:"key"`

	DeviceVLANTesting bool                      `json:"device_vlan_testing"`
	Enabled           bool                      `json:"enabled"`
	Mode              string                    `json:"mode,omitempty"` // auto|custom
	Pages             SettingTestAndCommitPages `json:"pages,omitempty"`
}

func (dst *SettingTestAndCommit) UnmarshalJSON(b []byte) error {
	type Alias SettingTestAndCommit
	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(dst),
	}

	err := json.Unmarshal(b, &aux)
	if err != nil {
		return fmt.Errorf("unable to unmarshal alias: %w", err)
	}

	return nil
}

type SettingTestAndCommitPages struct {
	Internet        bool `json:"internet"`
	NetworkSettings bool `json:"network_settings"`
	VPN             bool `json:"vpn"`
}

func (dst *SettingTestAndCommitPages) UnmarshalJSON(b []byte) error {
	type Alias SettingTestAndCommitPages
	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(dst),
	}

	err := json.Unmarshal(b, &aux)
	if err != nil {
		return fmt.Errorf("unable to unmarshal alias: %w", err)
	}

	return nil
}

func (c *Client) getSettingTestAndCommit(ctx context.Context, site string) (*SettingTestAndCommit, error) {
	var respBody struct {
		Meta meta                   `json:"meta"`
		Data []SettingTestAndCommit `json:"data"`
	}

	err := c.do(ctx, "GET", fmt.Sprintf("s/%s/get/setting/test_and_commit", site), nil, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	d := respBody.Data[0]
	return &d, nil
}

func (c *Client) updateSettingTestAndCommit(ctx context.Context, site string, d *SettingTestAndCommit) (*SettingTestAndCommit, error) {
	var respBody struct {
		Meta meta                   `json:"meta"`
		Data []SettingTestAndCommit `json:"data"`
	}

	d.Key = "test_and_commit"
	err := c.do(ctx, "PUT", fmt.Sprintf("s/%s/set/setting/test_and_commit", site), d, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	new := respBody.Data[0]

	return &new, nil
}
