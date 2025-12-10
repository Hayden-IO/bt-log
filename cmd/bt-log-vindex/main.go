// Copyright 2025 Google LLC. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// sumdb brings up a verifiable index for the Go SumDB.
// This requires a proxy to be running to bridge to a tlog-tiles API.
// See the README for usage details.
package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/incubator/vindex"
	"golang.org/x/mod/sumdb/note"
	"k8s.io/klog/v2"
)

var (
	outputLogPrivKeyFile = flag.String("output_log_private_key_path", "", "Location of private key file. If unset, uses the contents of the OUTPUT_LOG_PRIVATE_KEY environment variable.")
	storageDir           = flag.String("storage_dir", "", "Root directory in which to store the data for the demo. This will create subdirectories for the Output Log, and allocate space to store the verifiable map persistence.")
	persistIndex         = flag.Bool("persist_index", false, "Set to true to use a disk-based implementation of the verifiable index. This can be slow, but useful in situations where memory is constrained.")
	listen               = flag.String("listen", ":8090", "Address to set up HTTP server listening on")
)

func main() {
	klog.InitFlags(nil)
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx); err != nil {
		klog.Exitf("Run failed: %v", err)
	}
}

func run(ctx context.Context) error {
	// Set up storage for the input log, index, and output log.
	if *storageDir == "" {
		return errors.New("storage_dir must be set")
	}
	inputLogDir := path.Join(*storageDir, "inputlog")
	outputLogDir := path.Join(*storageDir, "outputlog")
	mapRoot := path.Join(*storageDir, "vindex")

	if err := os.MkdirAll(inputLogDir, 0o755); err != nil {
		return fmt.Errorf("failed to create input log directory: %v", err)
	}
	if err := os.MkdirAll(outputLogDir, 0o755); err != nil {
		return fmt.Errorf("failed to create output log directory: %v", err)
	}
	if err := os.MkdirAll(mapRoot, 0o755); err != nil {
		return fmt.Errorf("failed to create vindex directory: %v", err)
	}

	btlogV, err := note.NewVerifier("binarytransparency.log/example+fc12bdc2+AQzDot9+BB1+8L8+6cGSFhfVPSbSHYc93yhMoXguHbra")
	if err != nil {
		return err
	}
	btlogUrl, err := url.Parse("http://localhost:8080/")
	if err != nil {
		return err
	}
	inputLog, err := vindex.NewTiledInputLog(btlogUrl, btlogV, vindex.InputLogOpts{
		HttpClient: http.DefaultClient,
		Origin:     "binarytransparency.log/example",
	})
	if err != nil {
		return err
	}

	outputLog, outputCloser := outputLogOrDie(ctx, outputLogDir)
	defer outputCloser()

	vi, err := vindex.NewVerifiableIndex(ctx, inputLog, mapFn, outputLog, mapRoot, vindex.Options{
		PersistIndex: *persistIndex,
	})
	if err != nil {
		return fmt.Errorf("failed to create vindex: %v", err)
	}

	// Run a web server to serve the input log, index, and output log.
	go runWebServer(vi, outputLogDir)

	// Keeps the map synced with the latest published input log state.
	go maintainMap(ctx, vi)

	<-ctx.Done()
	return nil
}

// outputLogOrDie returns an output log using a POSIX log in the given directory.
func outputLogOrDie(ctx context.Context, outputLogDir string) (log vindex.OutputLog, closer func()) {
	s, v := getOutputLogSignerVerifierOrDie()

	l, c, err := vindex.NewOutputLog(ctx, outputLogDir, s, v)
	if err != nil {
		klog.Exitf("Failed to create Output Log: %v", err)
	}
	return l, c
}

// maintainMap reads entries from the log and sync them to the vindex.
func maintainMap(ctx context.Context, vi *vindex.VerifiableIndex) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		if err := vi.Update(ctx); err != nil {
			klog.Warningf("Failed to Update index: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func runWebServer(vi *vindex.VerifiableIndex, outLogDir string) {
	web := NewServer(vi.Lookup)

	olfs := http.FileServer(http.Dir(outLogDir))
	r := mux.NewRouter()
	r.PathPrefix("/outputlog/").Handler(http.StripPrefix("/outputlog/", olfs))
	web.registerHandlers(r)
	hServer := &http.Server{
		Addr:    *listen,
		Handler: r,
	}
	go func() {
		if err := hServer.ListenAndServe(); err != http.ErrServerClosed {
			klog.Warningf("Error from HTTP server: %v", err)
		}
	}()
	klog.Infof("Started HTTP server listening on %s", *listen)
}

// Read output log private key from file or environment variable and generate the
// note Signer and Verifier pair for it.
func getOutputLogSignerVerifierOrDie() (note.Signer, note.Verifier) {
	var privKey string
	var err error
	if len(*outputLogPrivKeyFile) > 0 {
		privKey, err = getKeyFile(*outputLogPrivKeyFile)
		if err != nil {
			klog.Exitf("Unable to get private key: %v", err)
		}
	} else {
		privKey = os.Getenv("OUTPUT_LOG_PRIVATE_KEY")
		if len(privKey) == 0 {
			klog.Exit("Supply private key file path using --output_log_private_key_path or set OUTPUT_LOG_PRIVATE_KEY environment variable")
		}
	}
	s, v, err := fnote.NewEd25519SignerVerifier(privKey)
	if err != nil {
		klog.Exitf("Failed to get signer/verifier: %v", err)
	}
	return s, v
}

func getKeyFile(path string) (string, error) {
	k, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("failed to read key file: %w", err)
	}
	return string(k), nil
}

type PyPILogEntry struct {
	Filename string `json:"filename"` // e.g. pypi_attestations-0.0.27.tar.gz for source distributions or pypi_attestations-0.0.27-py3-none-any.whl for wheels
	Checksum string `json:"checksum"` // e.g. sha256:5141b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be92
	Identity string `json:"identity"` // e.g. https://github.com/octo-org/octo-automation/.github/workflows/oidc.yml@refs/heads/main
}

func (e PyPILogEntry) Marshal() ([]byte, error) {
	if e.Filename == "" {
		return nil, fmt.Errorf("filename empty")
	}
	if e.Checksum == "" {
		return nil, fmt.Errorf("checksum empty")
	}
	if e.Identity != "" {
		return []byte(fmt.Sprintf("%s\n%s\n%s", e.Filename, e.Checksum, e.Identity)), nil
	} else {
		return []byte(fmt.Sprintf("%s\n%s", e.Filename, e.Checksum)), nil
	}
}

func (e *PyPILogEntry) Unmarshal(u []byte) error {
	s := strings.Split(string(u), "\n")
	switch len(s) {
	case 2:
		e.Filename = s[0]
		e.Checksum = s[1]
		return nil
	case 3:
		e.Filename = s[0]
		e.Checksum = s[1]
		e.Identity = s[2]
		return nil
	default:
		return fmt.Errorf("incorrect encoding, must contain filename and checksum and optionally identity")
	}
}

func mapFn(data []byte) [][32]byte {
	var entry PyPILogEntry
	if err := entry.Unmarshal(data); err != nil {
		panic(err)
	}
	n := strings.Split(entry.Filename, "-")
	var keys [][32]byte
	keys = append(keys, sha256.Sum256([]byte(n[0])))
	if entry.Identity != "" {
		switch {
		case strings.HasPrefix(entry.Identity, "https://github.com/"):
			parts := strings.Split(entry.Identity, "@")
			// the workflow name minus the branch or tag
			keys = append(keys, sha256.Sum256([]byte(parts[0])))
		case strings.HasPrefix(entry.Identity, "https://gitlab.com/"):
			parts := strings.Split(entry.Identity, "@")
			// the workflow name minus the branch or tag
			keys = append(keys, sha256.Sum256([]byte(parts[0])))
		default:
			keys = append(keys, sha256.Sum256([]byte(entry.Identity)))
		}
	}
	return keys
}
