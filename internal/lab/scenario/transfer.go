package scenario

import (
	"errors"
	"strconv"
	"time"
)

// TransferConfig contains only public local experiment settings. A zero
// configuration selects the original demo, including its manual settlement.
type TransferConfig struct {
	DoubleBuffer bool   `json:"double_buffer"`
	ReverseCap   string `json:"reverse_cap,omitempty"`
	Mode         string `json:"mode"`
	Vouchers     int    `json:"vouchers"`
	Denomination uint64 `json:"denomination"`
	Budget       uint64 `json:"budget"`
	Grant        uint64 `json:"grant_bytes"`
	Window       uint64 `json:"window_bytes"`
	Payload      int    `json:"payload_bytes"`
	PaceMS       int    `json:"pace_ms"`
	TTL          int    `json:"ttl_sec"`
	Grace        uint64 `json:"grace_sec"`
}

// TransferSettings contains normalized settings only, never wallet contents.
func (m *Manager) TransferSettings() TransferConfig {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.transfer
}

// Go JSON must wait for real expiry. Only the independent Anvil scenario
// advances its private chain clock for the final refund.
func (m *Manager) AcceptanceTimeout(base time.Duration) time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t := m.transfer
	if t.streaming() && m.profile == ProfileSchemeALocal {
		return base + time.Duration(t.TTL+int(t.Grace))*time.Second
	}
	return base
}

func (t TransferConfig) streaming() bool { return t.Mode == "stream" || t.Mode == "control" }
func (t TransferConfig) cost() uint64    { return uint64(t.Vouchers) * t.Denomination }
func (o *StartOptions) configureTransfer(profile, pad string) error {
	t := &o.Transfer
	if t.Mode == "stream" {
		if t.ReverseCap == "" {
			t.ReverseCap = "third"
		}
		if t.ReverseCap != "third" && t.ReverseCap != "half" {
			return errors.New("reverse-cap 只接受 third 或 half")
		}
	} else if t.DoubleBuffer || t.ReverseCap != "" {
		return errors.New("双缓冲和反向提前量上限只适用于 stream")
	}
	if t.Mode == "" || t.Mode == "demo" {
		*t = TransferConfig{Mode: "demo", Vouchers: 10, Denomination: defaultVoucherDen, Grant: demoGrantBytes, Payload: 6400}
		if o.GrantTTLSec == 0 {
			o.GrantTTLSec = 120
		}
	} else {
		if !t.streaming() || (profile != ProfileSchemeALocal && profile != ProfileSchemeAEVMLocal) || pad != "fixed" {
			return errors.New("stream/control 仅支持两种 Scheme A 本地三跳与固定填充")
		}
		if t.Vouchers == 0 {
			t.Vouchers = 40
		}
		if t.Denomination == 0 {
			t.Denomination = 120000
		}
		if t.Grant == 0 {
			t.Grant = 33600
		}
		if t.Window == 0 {
			t.Window = 7200
		}
		if t.Payload == 0 {
			t.Payload = 65536
		}
		if o.GrantTTLSec == 0 {
			o.GrantTTLSec = 12
			if profileUsesEVM(profile) {
				o.GrantTTLSec = 300
			}
		}
		if o.GraceSec == 0 {
			o.GraceSec = 4
		}
		if t.Vouchers < 5 || t.Vouchers > 50 || t.Denomination > 10000000 ||
			t.Grant < 12000 || t.Grant%1200 != 0 || t.Grant > t.Denomination/3 ||
			t.Window < 2400 || t.Window > min(t.Grant/2, 16384) || t.Window%1200 != 0 ||
			t.Payload < 64 || t.Payload > 256*1024 || t.PaceMS < 0 || t.PaceMS > 100 ||
			o.GrantTTLSec < 6 || o.GrantTTLSec > 3600 || o.GraceSec > 600 {
			return errors.New("持续模式参数无效，请检查券额、张数、授权、未确认窗口和时间范围")
		}
		if o.SeedAlice == 0 {
			o.SeedAlice = t.cost()
		}
		if o.SeedAlice > 500000000 || uint64(o.AutoBuy)*t.Denomination > o.SeedAlice {
			return errors.New("启动预算超限或不足以支付自动购券")
		}
	}
	if o.SeedAlice == 0 {
		o.SeedAlice = 600000
	}
	t.Budget, t.TTL, t.Grace = o.SeedAlice, o.GrantTTLSec, o.GraceSec
	return nil
}

func (t TransferConfig) meterArgs(args []string) []string {
	if !t.streaming() {
		return args
	}
	policy := "adaptive"
	if t.Mode == "control" {
		policy = "static"
	}
	if t.DoubleBuffer {
		args = append(args, "-double-buffer")
	}
	if t.ReverseCap == "half" {
		args = append(args, "-reverse-half")
	}
	return append(args, "-stream-policy", policy, "-meter-min-window", "2400", "-meter-max-window", strconv.FormatUint(t.Window, 10), "-meter-backpressure", "2s")
}
