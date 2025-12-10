package main

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

type PyPIFile struct {
	Filename string            `json:"filename"`
	Hashes   map[string]string `json:"hashes,omitempty"`
	// Provenance is a URL to a JSON file containing attestations.
	Provenance string `json:"provenance,omitempty"`
}

type PyPIPackage struct {
	Files []PyPIFile `json:"files"`
}

// ProvenanceBundle represents the structure of the JSON file at the provenance URL.
type ProvenanceBundle struct {
	AttestationBundles []struct {
		Attestations []struct {
			VerificationMaterial struct {
				Certificate string `json:"certificate"`
			} `json:"verification_material"`
		} `json:"attestations"`
	} `json:"attestation_bundles"`
}

type PackageArtifact struct {
	Filename string
	Hashes   map[string]string
	Identity string
}

var (
	// Created with:
	// curl -H "Accept: application/vnd.pypi.simple.v1+json" "https://pypi.org/simple/" > pypi_packages
	// cat pypi_packages| jq -r '.projects[] | .name' > package_names
	packagesFile = flag.String("packages-file", "", "path to a file containing a newline-separated list of packages to populate")
)

const numWorkers = 10

func main() {
	flag.Parse()

	if *packagesFile == "" {
		log.Fatalf("--packages-file must be set")
	}

	file, err := os.Open(*packagesFile)
	if err != nil {
		log.Fatalf("failed to open packages file %q: %v", *packagesFile, err)
	}
	defer file.Close()

	packages := make(chan string, numWorkers)
	var wg sync.WaitGroup

	for i := 1; i <= numWorkers; i++ {
		wg.Add(1)
		go worker(i, packages, &wg)
	}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		pkgName := scanner.Text()
		if pkgName == "" {
			continue
		}
		packages <- pkgName
	}

	close(packages)
	wg.Wait()
}

func worker(id int, packages <-chan string, wg *sync.WaitGroup) {
	defer wg.Done()
	client := &http.Client{
		Timeout: 30 * time.Second,
	}
	for pkgName := range packages {
		log.Printf("worker %d processing %s", id, pkgName)
		processPackage(pkgName, client)
		time.Sleep(250 * time.Millisecond)
	}
}

func processPackage(pkgName string, client *http.Client) {
	url := fmt.Sprintf("https://pypi.org/simple/%s/", pkgName)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		log.Printf("failed to create request for %s: %v", pkgName, err)
		return
	}
	req.Header.Add("Accept", "application/vnd.pypi.simple.v1+json")

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("failed to fetch package %s: %v", pkgName, err)
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Printf("failed to read response body for %s: %v", pkgName, err)
		return
	}

	var pypiPkg PyPIPackage
	if err := json.Unmarshal(body, &pypiPkg); err != nil {
		log.Printf("failed to unmarshal JSON for %s: %v", pkgName, err)
		return
	}

	var artifacts []PackageArtifact
	var artifactWg sync.WaitGroup
	// Semaphore to limit concurrency to localhost to 25
	sem := make(chan struct{}, 25)
	for _, f := range pypiPkg.Files {
		if len(f.Hashes) == 0 {
			log.Printf("no hashes for %s", f.Filename)
			continue
		}

		var identity string
		if f.Provenance != "" {
			provResp, err := client.Get(f.Provenance)
			if err != nil {
				log.Printf("failed to fetch provenance for %s: %v", f.Filename, err)
			} else {
				defer provResp.Body.Close()
				provBody, err := io.ReadAll(provResp.Body)
				if err != nil {
					log.Printf("failed to read provenance body for %s: %v", f.Filename, err)
				} else {
					var bundle ProvenanceBundle
					if err := json.Unmarshal(provBody, &bundle); err != nil {
						log.Printf("failed to unmarshal provenance for %s: %v", f.Filename, err)
					} else if len(bundle.AttestationBundles) > 0 && len(bundle.AttestationBundles[0].Attestations) > 0 {
						certB64 := bundle.AttestationBundles[0].Attestations[0].VerificationMaterial.Certificate
						certBytes, err := base64.StdEncoding.DecodeString(certB64)
						if err != nil {
							log.Printf("failed to decode certificate for %s: %v", f.Filename, err)
						} else {
							cert, err := x509.ParseCertificate(certBytes)
							if err != nil {
								log.Printf("failed to parse certificate for %s: %v", f.Filename, err)
							} else if len(cert.URIs) > 0 {
								identity = cert.URIs[0].String()
							}
						}
					}
				}
			}
		}

		a := PackageArtifact{
			Filename: f.Filename,
			Hashes:   f.Hashes,
			Identity: identity,
		}
		artifacts = append(artifacts, a)

		for algo, hash := range a.Hashes {
			artifactWg.Add(1)
			go func(a PackageArtifact, algo, hash string) {
				defer artifactWg.Done()
				// Acquire a token from the semaphore
				sem <- struct{}{}
				// Release the token when the goroutine completes
				defer func() { <-sem }()
				checksum := fmt.Sprintf("%s:%s", algo, hash)
				payload := map[string]string{
					"filename": a.Filename,
					"checksum": checksum,
				}
				if a.Identity != "" {
					payload["identity"] = a.Identity
				}
				jsonData, err := json.Marshal(payload)
				if err != nil {
					log.Printf("failed to marshal payload for %s: %v", a.Filename, err)
					return
				}

				addURL := "http://localhost:8080/add"
				resp, err := client.Post(addURL, "application/json", bytes.NewBuffer(jsonData))
				if err != nil {
					log.Printf("failed to post artifact %s to log: %v", a.Filename, err)
					return
				}
				defer resp.Body.Close()

				if resp.StatusCode != http.StatusOK {
					body, _ := io.ReadAll(resp.Body)
					log.Printf("failed to add artifact %s, status: %s, body: %s", a.Filename, resp.Status, body)
					return
				}
				log.Printf("successfully added artifact %s with checksum %s", a.Filename, checksum)
			}(a, algo, hash)
		}
	}
	artifactWg.Wait()
	log.Printf("found %d artifacts for %s", len(artifacts), pkgName)
}
