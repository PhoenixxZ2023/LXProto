//go:build amd64

package main

import _ "embed"

//go:embed assets/dnstt-amd64
var dnsttBinary []byte
