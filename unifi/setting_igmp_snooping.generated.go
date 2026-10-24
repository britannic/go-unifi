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

type SettingIgmpSnooping struct {
	ID     string `json:"_id,omitempty"`
	SiteID string `json:"site_id,omitempty"`

	Hidden   bool   `json:"attr_hidden,omitempty"`
	HiddenID string `json:"attr_hidden_id,omitempty"`
	NoDelete bool   `json:"attr_no_delete,omitempty"`
	NoEdit   bool   `json:"attr_no_edit,omitempty"`

	Key string `json:"key"`

	AutoUnknownTrafficHandling         bool                                  `json:"auto_unknown_traffic_handling"`
	Enabled                            bool                                  `json:"enabled"`
	FailoverQuerier                    string                                `json:"failover_querier,omitempty"`
	FastleaveForNetworkIDs             []string                              `json:"fastleave_for_network_ids,omitempty"`
	FloodKnownProtocols                bool                                  `json:"flood_known_protocols"`
	FloodUnknownMulticastForNetworkIDs []string                              `json:"flood_unknown_multicast_for_network_ids,omitempty"`
	ForwardUnknownMcastRouterPorts     bool                                  `json:"forward_unknown_mcast_router_ports"`
	NetworkIDs                         []string                              `json:"network_ids,omitempty"`
	PrimaryQuerier                     string                                `json:"primary_querier,omitempty"`
	QuerierAddresses                   []SettingIgmpSnoopingQuerierAddresses `json:"querier_addresses,omitempty"`
	QuerierMode                        string                                `json:"querier_mode,omitempty"`              // PRIMARY_AND_FAILOVER|CUSTOM|OFF
	QuerierSubscriptionMode            string                                `json:"querier_subscription_mode,omitempty"` // ALL|CUSTOM
	QuerierSwitches                    []string                              `json:"querier_switches,omitempty"`
	SubscriptionMode                   string                                `json:"subscription_mode,omitempty"` // ALL|CUSTOM
	Switches                           []string                              `json:"switches,omitempty"`
}

func (dst *SettingIgmpSnooping) UnmarshalJSON(b []byte) error {
	type Alias SettingIgmpSnooping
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

type SettingIgmpSnoopingQuerierAddresses struct {
	MAC            string `json:"mac,omitempty"`
	NetworkID      string `json:"network_id"`
	QuerierAddress string `json:"querier_address,omitempty"`
	QueryInterval  int    `json:"query_interval,omitempty"` // [3-9][0-9]|1[0-7][0-9]|180
}

func (dst *SettingIgmpSnoopingQuerierAddresses) UnmarshalJSON(b []byte) error {
	type Alias SettingIgmpSnoopingQuerierAddresses
	aux := &struct {
		QueryInterval emptyStringInt `json:"query_interval"`

		*Alias
	}{
		Alias: (*Alias)(dst),
	}

	err := json.Unmarshal(b, &aux)
	if err != nil {
		return fmt.Errorf("unable to unmarshal alias: %w", err)
	}
	dst.QueryInterval = int(aux.QueryInterval)

	return nil
}

func (c *Client) getSettingIgmpSnooping(ctx context.Context, site string) (*SettingIgmpSnooping, error) {
	var respBody struct {
		Meta meta                  `json:"meta"`
		Data []SettingIgmpSnooping `json:"data"`
	}

	err := c.do(ctx, "GET", fmt.Sprintf("s/%s/get/setting/igmp_snooping", site), nil, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	d := respBody.Data[0]
	return &d, nil
}

func (c *Client) updateSettingIgmpSnooping(ctx context.Context, site string, d *SettingIgmpSnooping) (*SettingIgmpSnooping, error) {
	var respBody struct {
		Meta meta                  `json:"meta"`
		Data []SettingIgmpSnooping `json:"data"`
	}

	d.Key = "igmp_snooping"
	err := c.do(ctx, "PUT", fmt.Sprintf("s/%s/set/setting/igmp_snooping", site), d, &respBody)
	if err != nil {
		return nil, err
	}

	if len(respBody.Data) != 1 {
		return nil, &NotFoundError{}
	}

	new := respBody.Data[0]

	return &new, nil
}
