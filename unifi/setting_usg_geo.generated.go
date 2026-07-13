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

type SettingUsgGeo struct {
	ID     string `json:"_id,omitempty"`
	SiteID string `json:"site_id,omitempty"`

	Hidden   bool   `json:"attr_hidden,omitempty"`
	HiddenID string `json:"attr_hidden_id,omitempty"`
	NoDelete bool   `json:"attr_no_delete,omitempty"`
	NoEdit   bool   `json:"attr_no_edit,omitempty"`

	Key string `json:"key"`

	IPFiltering SettingUsgGeoIPFiltering `json:"ip_filtering,omitempty"`
}

func (dst *SettingUsgGeo) UnmarshalJSON(b []byte) error {
	type Alias SettingUsgGeo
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

type SettingUsgGeoIPFiltering struct {
	Action           string `json:"action,omitempty"`    // block|allow
	Countries        string `json:"countries,omitempty"` // ^([A-Z]{2})?(,[A-Z]{2}){0,149}$
	Enabled          bool   `json:"enabled"`
	TrafficDirection string `json:"traffic_direction,omitempty"` // ^(both|ingress|egress)$
}

func (dst *SettingUsgGeoIPFiltering) UnmarshalJSON(b []byte) error {
	type Alias SettingUsgGeoIPFiltering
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

func (c *Client) getSettingUsgGeo(ctx context.Context, site string) (*SettingUsgGeo, error) {
	var respBody struct {
		Meta meta            `json:"meta"`
		Data []SettingUsgGeo `json:"data"`
	}

	err := c.do(ctx, "GET", fmt.Sprintf("s/%s/get/setting/usg_geo", site), nil, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	d := respBody.Data[0]
	return &d, nil
}

func (c *Client) updateSettingUsgGeo(ctx context.Context, site string, d *SettingUsgGeo) (*SettingUsgGeo, error) {
	var respBody struct {
		Meta meta            `json:"meta"`
		Data []SettingUsgGeo `json:"data"`
	}

	d.Key = "usg_geo"
	err := c.do(ctx, "PUT", fmt.Sprintf("s/%s/set/setting/usg_geo", site), d, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	new := respBody.Data[0]

	return &new, nil
}
