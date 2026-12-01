// Package version identifies the build.
package version

// Value is the release version. Release builds stamp it with the linker:
//
//	go build -ldflags "-X github.com/camamacheiro/certtide-cli/engine-go/internal/version.Value=0.1.0"
//
// The source default is the development version, so an unstamped build always
// reports that it is not a release.
var Value = "0.0.0-dev"

// String reports the version of this build.
func String() string { return Value }
