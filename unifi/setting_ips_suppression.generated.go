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

type SettingIpsSuppression struct {
	ID     string `json:"_id,omitempty"`
	SiteID string `json:"site_id,omitempty"`

	Hidden   bool   `json:"attr_hidden,omitempty"`
	HiddenID string `json:"attr_hidden_id,omitempty"`
	NoDelete bool   `json:"attr_no_delete,omitempty"`
	NoEdit   bool   `json:"attr_no_edit,omitempty"`

	Key string `json:"key"`

	Alerts    []SettingIpsSuppressionAlerts    `json:"alerts,omitempty"`
	Whitelist []SettingIpsSuppressionWhitelist `json:"whitelist,omitempty"`
}

func (dst *SettingIpsSuppression) UnmarshalJSON(b []byte) error {
	type Alias SettingIpsSuppression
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

type SettingIpsSuppressionAlerts struct {
	Category  string                          `json:"category,omitempty"`
	Gid       int                             `json:"gid,omitempty"`
	ID        int                             `json:"id,omitempty"`
	Signature string                          `json:"signature,omitempty"`
	Tracking  []SettingIpsSuppressionTracking `json:"tracking,omitempty"`
	Type      string                          `json:"type,omitempty"` // all|track
}

func (dst *SettingIpsSuppressionAlerts) UnmarshalJSON(b []byte) error {
	type Alias SettingIpsSuppressionAlerts
	aux := &struct {
		Gid emptyStringInt `json:"gid"`
		ID  emptyStringInt `json:"id"`

		*Alias
	}{
		Alias: (*Alias)(dst),
	}

	err := json.Unmarshal(b, &aux)
	if err != nil {
		return fmt.Errorf("unable to unmarshal alias: %w", err)
	}
	dst.Gid = int(aux.Gid)
	dst.ID = int(aux.ID)

	return nil
}

type SettingIpsSuppressionTracking struct {
	Direction string `json:"direction,omitempty"` // both|src|dest
	Mode      string `json:"mode,omitempty"`      // ip|subnet|network
	Value     string `json:"value,omitempty"`
}

func (dst *SettingIpsSuppressionTracking) UnmarshalJSON(b []byte) error {
	type Alias SettingIpsSuppressionTracking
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

type SettingIpsSuppressionWhitelist struct {
	Direction string `json:"direction,omitempty"` // both|src|dest
	Mode      string `json:"mode,omitempty"`      // ip|subnet|network
	Value     string `json:"value,omitempty"`
}

func (dst *SettingIpsSuppressionWhitelist) UnmarshalJSON(b []byte) error {
	type Alias SettingIpsSuppressionWhitelist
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

func (c *Client) getSettingIpsSuppression(ctx context.Context, site string) (*SettingIpsSuppression, error) {
	var respBody struct {
		Meta meta                    `json:"meta"`
		Data []SettingIpsSuppression `json:"data"`
	}

	err := c.do(ctx, "GET", fmt.Sprintf("s/%s/get/setting/ips_suppression", site), nil, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	d := respBody.Data[0]
	return &d, nil
}

func (c *Client) updateSettingIpsSuppression(ctx context.Context, site string, d *SettingIpsSuppression) (*SettingIpsSuppression, error) {
	var respBody struct {
		Meta meta                    `json:"meta"`
		Data []SettingIpsSuppression `json:"data"`
	}

	d.Key = "ips_suppression"
	err := c.do(ctx, "PUT", fmt.Sprintf("s/%s/set/setting/ips_suppression", site), d, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	new := respBody.Data[0]

	return &new, nil
}
