// OxiRush
// Copyright 2026 Valentin D'Emmanuele
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this
// file except in compliance with the License. You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0. Unless required by applicable law or agreed
// to in writing, software distributed under the License is distributed on an "AS IS"
// BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under the
// License.

// The workloads of `measure` of the benches, with go-pfcp:
//
//	go-pfcp WORKLOAD ROUNDS HEX
//
// Run verify before timing to check encoded bytes and selected numeric fields.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

var sink uint64

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "go-pfcp WORKLOAD ROUNDS HEX")
		os.Exit(2)
	}
	rounds := must(strconv.Atoi(os.Args[2]))
	if rounds < 1 {
		panic("expected at least one round")
	}
	octets := must(hex.DecodeString(os.Args[3]))
	parsed, err := message.Parse(octets)
	if err != nil {
		fmt.Fprintln(os.Stderr, "go-pfcp does not parse the message:", err)
		os.Exit(1)
	}
	call := func() {
		if _, err := message.Parse(octets); err != nil {
			panic(err)
		}
	}
	switch os.Args[1] {
	case "verify":
		verify(parsed, octets)
		return
	case "decode":
	case "read":
		call = func() {
			m, err := message.Parse(octets)
			if err != nil {
				panic(err)
			}
			sink += read(m)
		}
	case "encode", "encode_into":
		var reuse []byte
		if os.Args[1] == "encode_into" {
			reuse = make([]byte, parsed.MarshalLen())
		}
		call = func() {
			out := reuse
			if out == nil {
				out = make([]byte, parsed.MarshalLen())
			}
			if err := parsed.MarshalTo(out); err != nil {
				panic(err)
			}
			sink += uint64(len(out))
		}
	default:
		panic("unknown workload: " + os.Args[1])
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	call()
	runtime.ReadMemStats(&after)
	started := time.Now()
	for i := 0; i < rounds; i++ {
		call()
	}
	elapsed := time.Since(started)
	fmt.Fprintf(os.Stderr, "%s: %.0f ns a round (a note), %d allocations\n", os.Args[1], float64(elapsed.Nanoseconds())/float64(max(rounds, 1)), after.Mallocs-before.Mallocs)
	fmt.Println(sink)
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

type field struct {
	name  string
	index int
	value uint64
}

func verify(m message.Message, original []byte) {
	output := make([]byte, m.MarshalLen())
	if err := m.MarshalTo(output); err != nil {
		panic(err)
	}
	if !bytes.Equal(output, original) {
		panic("encoding changed the input")
	}
	var values []field
	visit(m, func(name string, i int, n uint64) { values = append(values, field{name, i, n}) })
	sort.SliceStable(values, func(i, j int) bool {
		a, b := values[i], values[j]
		if a.name == b.name {
			return a.index < b.index
		}
		return a.name < b.name
	})
	for _, v := range values {
		fmt.Println(v.name, v.index, v.value)
	}
}

func read(m message.Message) uint64 {
	var sum uint64
	visit(m, func(_ string, _ int, value uint64) { sum += value })
	return sum
}

// Read the numeric fields selected by the Rust workload. Every accessor must succeed.
func visit(m message.Message, add func(string, int, uint64)) {
	address := func(name string, i int, ip net.IP) {
		if ip != nil {
			add(name, i, uint64(binary.BigEndian.Uint32(ip.To4())))
		}
	}
	add("sequence", 0, uint64(m.Sequence()))
	if hb, ok := m.(*message.HeartbeatRequest); ok {
		if hb.RecoveryTimeStamp != nil {
			stamp := must(hb.RecoveryTimeStamp.RecoveryTimeStamp())
			add("heartbeat.time", 0, uint64(stamp.Unix()+2208988800))
		}
		if hb.SourceIPAddress != nil {
			address("heartbeat.ipv4", 0, must(hb.SourceIPAddress.SourceIPAddress()).IPv4Address)
		}
	}
	request, ok := m.(*message.SessionEstablishmentRequest)
	if !ok {
		return
	}
	if request.CPFSEID != nil {
		seid := must(request.CPFSEID.FSEID())
		add("cp.seid", 0, seid.SEID)
		address("cp.ipv4", 0, seid.IPv4Address)
	}
	for i, pdr := range request.CreatePDR {
		for _, x := range must(pdr.CreatePDR()) {
			switch x.Type {
			case ie.PDRID:
				add("pdr.id", i, uint64(must(x.PDRID())))
			case ie.Precedence:
				add("pdr.precedence", i, uint64(must(x.Precedence())))
			case ie.FARID:
				add("pdr.far", i, uint64(must(x.FARID())))
			case ie.URRID:
				add("pdr.urr", i, uint64(must(x.URRID())))
			case ie.QERID:
				add("pdr.qer", i, uint64(must(x.QERID())))
			case ie.PDI:
				for _, y := range must(x.PDI()) {
					switch y.Type {
					case ie.SourceInterface:
						add("pdr.source", i, uint64(must(y.SourceInterface())))
					case ie.FTEID:
						tunnel := must(y.FTEID())
						choose := tunnel.Flags >> 2 & 1
						add("pdr.choose", i, uint64(choose))
						if choose == 0 {
							add("pdr.teid", i, uint64(tunnel.TEID))
						}
						address("pdr.ipv4", i, tunnel.IPv4Address)
					case ie.UEIPAddress:
						address("pdr.ue", i, must(y.UEIPAddress()).IPv4Address)
					case ie.QFI:
						add("pdr.qfi", i, uint64(must(y.QFI())))
					}
				}
			}
		}
	}
	for i, far := range request.CreateFAR {
		for _, x := range must(far.CreateFAR()) {
			switch x.Type {
			case ie.FARID:
				add("far.id", i, uint64(must(x.FARID())))
			case ie.ApplyAction:
				action := must(x.ApplyAction())[0]
				add("far.forward", i, uint64(action>>1&1))
				add("far.buffer", i, uint64(action>>2&1))
			case ie.ForwardingParameters:
				for _, y := range must(x.ForwardingParameters()) {
					switch y.Type {
					case ie.DestinationInterface:
						add("far.destination", i, uint64(must(y.DestinationInterface())))
					case ie.OuterHeaderCreation:
						tunnel := must(y.OuterHeaderCreation())
						if tunnel.HasTEID() {
							add("far.teid", i, uint64(tunnel.TEID))
						}
						address("far.ipv4", i, tunnel.IPv4Address)
					}
				}
			}
		}
	}
	for i, urr := range request.CreateURR {
		for _, x := range must(urr.CreateURR()) {
			switch x.Type {
			case ie.URRID:
				add("urr.id", i, uint64(must(x.URRID())))
			case ie.MeasurementMethod:
				add("urr.volume", i, uint64(must(x.MeasurementMethod())>>1&1))
			case ie.ReportingTriggers:
				add("urr.threshold", i, uint64(must(x.ReportingTriggers())[0]>>1&1))
			case ie.VolumeThreshold:
				volume := must(x.VolumeThreshold())
				if volume.HasTOVOL() {
					add("urr.octets", i, volume.TotalVolume)
				}
			case ie.TimeThreshold:
				add("urr.time", i, uint64(must(x.TimeThreshold())/time.Second))
			}
		}
	}
	for i, qer := range request.CreateQER {
		for _, x := range must(qer.CreateQER()) {
			switch x.Type {
			case ie.QERID:
				add("qer.id", i, uint64(must(x.QERID())))
			case ie.GateStatus:
				add("qer.gate", i, uint64(must(x.GateStatusUL())))
			case ie.MBR:
				add("qer.ul", i, must(x.MBRUL()))
				add("qer.dl", i, must(x.MBRDL()))
			case ie.QFI:
				add("qer.qfi", i, uint64(must(x.QFI())))
			}
		}
	}
	if request.PDNType != nil {
		add("pdn", 0, uint64(must(request.PDNType.PDNType())))
	}
}
