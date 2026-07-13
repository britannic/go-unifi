package main

import (
	"archive/tar"
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/iancoleman/strcase"
	"github.com/ulikunitz/xz"
	"github.com/xor-gate/ar"
)

// fieldsJarPaths are the jars inside the controller .deb that may carry the
// api/fields JSON definitions, in precedence order: 10.x ships them in
// internal-dependencies.jar (ace.jar became a launcher stub), 9.x and earlier
// in the fat ace.jar. The first jar that yields field JSON wins; definitions
// are never merged across jars.
var fieldsJarPaths = []string{
	"./usr/lib/unifi/lib/internal/internal-dependencies.jar",
	"./usr/lib/unifi/lib/ace.jar",
}

func DownloadAndExtract(downloadUrl url.URL, outputDir string) error {
	targetInfo, err := os.Stat(outputDir)
	switch {
	case err == nil:
		if !targetInfo.IsDir() {
			return errors.New("fields info isn't a directory")
		}

		hasJSON, err := dirContainsJSON(outputDir)
		if err != nil {
			return err
		}
		if hasJSON {
			// already downloaded and extracted
			return nil
		}
		// leftovers from a broken run (e.g. only a jar): re-download
	case errors.Is(err, os.ErrNotExist):
	default:
		return err
	}

	// Download and extract into a temp dir and only move it into place once
	// complete, so a failed run can never leave a partial fields dir that a
	// later run mistakes for a valid cache.
	tmpDir := outputDir + ".tmp"
	if err := os.RemoveAll(tmpDir); err != nil {
		return err
	}
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	jarFiles, err := downloadJars(downloadUrl, tmpDir)
	if err != nil {
		return err
	}

	if err := extractJSON(jarFiles, tmpDir); err != nil {
		return err
	}

	// the jars have served their purpose; cache only the JSON
	for _, jarFile := range jarFiles {
		if err := os.Remove(jarFile); err != nil {
			return err
		}
	}

	if err := os.RemoveAll(outputDir); err != nil {
		return err
	}
	return os.Rename(tmpDir, outputDir)
}

func dirContainsJSON(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".json" {
			return true, nil
		}
	}
	return false, nil
}

func downloadJars(downloadUrl url.URL, outputDir string) ([]string, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, downloadUrl.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("unable to download UniFi Controller deb: %w", err)
	}

	debResp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("unable to download UniFi Controller deb: %w", err)
	}
	defer debResp.Body.Close()

	var uncompressedReader io.Reader

	arReader := ar.NewReader(debResp.Body)
	for {
		header, err := arReader.Next()
		if errors.Is(err, io.EOF) || header == nil {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("in ar next: %w", err)
		}

		// read the data file
		if header.Name == "data.tar.xz" {
			uncompressedReader, err = xz.NewReader(arReader)
			if err != nil {
				return nil, fmt.Errorf("in xz reader: %w", err)
			}
			break
		}
	}
	if uncompressedReader == nil {
		return nil, errors.New("unable to find .deb data file")
	}

	tarReader := tar.NewReader(uncompressedReader)

	found := make([]string, len(fieldsJarPaths))
	foundCount := 0

	for foundCount < len(fieldsJarPaths) {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("in next: %w", err)
		}

		idx := slices.Index(fieldsJarPaths, header.Name)
		if header.Typeflag != tar.TypeReg || idx < 0 || found[idx] != "" {
			// skipping
			continue
		}

		dstPath := filepath.Join(outputDir, filepath.Base(header.Name))
		if err := extractTarFile(tarReader, dstPath); err != nil {
			return nil, err
		}
		found[idx] = dstPath
		foundCount++
	}

	// keep precedence order regardless of where the jars sat in the tar
	jarFiles := make([]string, 0, foundCount)
	for _, jarFile := range found {
		if jarFile != "" {
			jarFiles = append(jarFiles, jarFile)
		}
	}

	if len(jarFiles) == 0 {
		return nil, fmt.Errorf("unable to find any field definition jar (%s) in controller package", strings.Join(fieldsJarPaths, ", "))
	}

	return jarFiles, nil
}

func extractTarFile(tarReader *tar.Reader, dstPath string) error {
	dst, err := os.Create(dstPath)
	if err != nil {
		return fmt.Errorf("unable to create temp file: %w", err)
	}

	if _, err := io.Copy(dst, tarReader); err != nil {
		_ = dst.Close()
		return fmt.Errorf("unable to write %s temp file: %w", filepath.Base(dstPath), err)
	}

	if err := dst.Close(); err != nil {
		return fmt.Errorf("unable to write %s temp file: %w", filepath.Base(dstPath), err)
	}

	return nil
}

// extractJSONFromJar copies the api/fields/*.json definitions out of one jar
// and returns how many it found.
func extractJSONFromJar(jarFile, fieldsDir string) (int, error) {
	jarZip, err := zip.OpenReader(jarFile)
	if err != nil {
		return 0, fmt.Errorf("unable to open jar: %w", err)
	}
	defer jarZip.Close()

	extracted := 0
	for _, f := range jarZip.File {
		if !strings.HasPrefix(f.Name, "api/fields/") || path.Ext(f.Name) != ".json" {
			// skip file
			continue
		}

		err = func() error {
			src, err := f.Open()
			if err != nil {
				return err
			}
			defer src.Close()

			dst, err := os.Create(filepath.Join(fieldsDir, filepath.Base(f.Name)))
			if err != nil {
				return err
			}
			defer dst.Close()

			_, err = io.Copy(dst, src)
			if err != nil {
				return err
			}

			return nil
		}()
		if err != nil {
			return 0, fmt.Errorf("unable to write JSON file: %w", err)
		}
		extracted++
	}

	return extracted, nil
}

func extractJSON(jarFiles []string, fieldsDir string) error {
	// jarFiles is in precedence order; the first jar carrying field
	// definitions wins so two jars can never mix definitions
	extracted := 0
	for _, jarFile := range jarFiles {
		n, err := extractJSONFromJar(jarFile, fieldsDir)
		if err != nil {
			return err
		}
		if n > 0 {
			extracted = n
			break
		}
	}

	if extracted == 0 {
		return fmt.Errorf("no api/fields/*.json field definitions found in %s; the controller package layout may have changed", strings.Join(jarFiles, ", "))
	}

	// Setting.json is required: most of the SDK's Setting* resources are
	// generated from its per-section split, so a package without it means
	// the layout changed and generation must fail loudly rather than
	// silently emit an SDK missing every Setting resource.
	settingsData, err := os.ReadFile(filepath.Join(fieldsDir, "Setting.json"))
	if err != nil {
		return fmt.Errorf("unable to open settings file: %w", err)
	}

	var settings map[string]interface{}
	err = json.Unmarshal(settingsData, &settings)
	if err != nil {
		return fmt.Errorf("unable to unmarshal settings: %w", err)
	}

	for k, v := range settings {
		fileName := fmt.Sprintf("Setting%s.json", strcase.ToCamel(k))

		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fmt.Errorf("unable to marshal setting %q: %w", k, err)
		}

		err = os.WriteFile(filepath.Join(fieldsDir, fileName), data, 0o755)
		if err != nil {
			return fmt.Errorf("unable to write new settings file: %w", err)
		}
	}

	// TODO: cleanup JSON
	return nil
}
