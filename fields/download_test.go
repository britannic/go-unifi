package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/ulikunitz/xz"
	"github.com/xor-gate/ar"
)

const (
	testUserJSON    = `{"mac": "^([0-9A-Fa-f]{2}:){5}([0-9A-Fa-f]{2})$", "name": ""}`
	testSettingJSON = `{"mgmt": {"x_ssh_enabled": "true|false"}}`

	// tar entry paths as they appear in the controller .deb.
	debAceJarPath          = "./usr/lib/unifi/lib/ace.jar"
	debInternalDepsJarPath = "./usr/lib/unifi/lib/internal/internal-dependencies.jar"
)

// debEntry is one file inside the deb's data.tar.xz; order is preserved.
type debEntry struct {
	name string
	data []byte
}

// buildJar returns an in-memory jar (zip) with the given entries.
func buildJar(t *testing.T, entries map[string]string) []byte {
	t.Helper()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

// stubLauncherJar mimics the 10.x ace.jar, which is only a launcher stub with
// no api/fields JSON in it.
func stubLauncherJar(t *testing.T) []byte {
	t.Helper()
	return buildJar(t, map[string]string{
		"META-INF/MANIFEST.MF":        "Main-Class: com.ubnt.ace.Launcher\n",
		"com/ubnt/ace/Launcher.class": "stub",
	})
}

// fieldsJar mimics a jar carrying the api/fields definitions (the 9.x fat
// ace.jar or the 10.x internal-dependencies.jar).
func fieldsJar(t *testing.T) []byte {
	t.Helper()
	return buildJar(t, map[string]string{
		"api/fields/User.json":    testUserJSON,
		"api/fields/Setting.json": testSettingJSON,
		"com/ubnt/some/App.class": "app",
	})
}

// buildDeb wraps the given tar entries into a data.tar.xz inside an ar
// archive, mimicking a UniFi controller .deb.
func buildDeb(t *testing.T, files []debEntry) []byte {
	t.Helper()

	var dataBuf bytes.Buffer
	xzw, err := xz.NewWriter(&dataBuf)
	require.NoError(t, err)
	tw := tar.NewWriter(xzw)
	for _, f := range files {
		require.NoError(t, tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     f.name,
			Mode:     0o644,
			Size:     int64(len(f.data)),
		}))
		_, err = tw.Write(f.data)
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())
	require.NoError(t, xzw.Close())

	var deb bytes.Buffer
	arw := ar.NewWriter(&deb)
	require.NoError(t, arw.WriteGlobalHeader())
	for _, member := range []debEntry{
		{"debian-binary", []byte("2.0\n")},
		{"data.tar.xz", dataBuf.Bytes()},
	} {
		require.NoError(t, arw.WriteHeader(&ar.Header{
			Name:    member.name,
			ModTime: time.Unix(0, 0),
			Mode:    0o644,
			Size:    int64(len(member.data)),
		}))
		_, err = arw.Write(member.data)
		require.NoError(t, err)
	}
	return deb.Bytes()
}

// serveDeb serves the deb over a local test server and returns its URL.
func serveDeb(t *testing.T, deb []byte, requests *int) url.URL {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests != nil {
			*requests++
		}
		_, _ = w.Write(deb)
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	return *u
}

func assertFieldsExtracted(t *testing.T, dir string) {
	t.Helper()

	userJSON, err := os.ReadFile(filepath.Join(dir, "User.json"))
	require.NoError(t, err, "expected User.json to be extracted")
	assert.JSONEq(t, testUserJSON, string(userJSON))

	_, err = os.Stat(filepath.Join(dir, "SettingMgmt.json"))
	require.NoError(t, err, "expected Setting.json to be split into SettingMgmt.json")

	jars, err := filepath.Glob(filepath.Join(dir, "*.jar"))
	require.NoError(t, err)
	assert.Empty(t, jars, "extracted jars should be removed from the fields dir")
}

func TestDownloadAndExtractTenXLayout(t *testing.T) {
	t.Parallel()

	// 10.x: ace.jar is a launcher stub, fields live in internal-dependencies.jar
	deb := buildDeb(t, []debEntry{
		{debAceJarPath, stubLauncherJar(t)},
		{debInternalDepsJarPath, fieldsJar(t)},
	})
	outputDir := filepath.Join(t.TempDir(), "v10.4.57")

	require.NoError(t, DownloadAndExtract(serveDeb(t, deb, nil), outputDir))
	assertFieldsExtracted(t, outputDir)
}

func TestDownloadAndExtractLegacyLayout(t *testing.T) {
	t.Parallel()

	// 9.x and earlier: ace.jar is the fat application jar carrying the fields
	deb := buildDeb(t, []debEntry{
		{debAceJarPath, fieldsJar(t)},
	})
	outputDir := filepath.Join(t.TempDir(), "v9.0.114")

	require.NoError(t, DownloadAndExtract(serveDeb(t, deb, nil), outputDir))
	assertFieldsExtracted(t, outputDir)
}

func TestDownloadAndExtractPrefersInternalDepsJar(t *testing.T) {
	t.Parallel()

	// when both jars carry field definitions, internal-dependencies.jar (the
	// 10.x application jar) must win deterministically rather than whichever
	// jar happens to come later in the tar stream
	staleUserJSON := `{"name": "", "stale": "true|false"}`
	aceWithStaleFields := buildJar(t, map[string]string{
		"api/fields/User.json":    staleUserJSON,
		"api/fields/Setting.json": testSettingJSON,
	})
	deb := buildDeb(t, []debEntry{
		{debInternalDepsJarPath, fieldsJar(t)},
		// last in the tar: a naive last-write-wins would pick the stale copy
		{debAceJarPath, aceWithStaleFields},
	})
	outputDir := filepath.Join(t.TempDir(), "v10.4.57")

	require.NoError(t, DownloadAndExtract(serveDeb(t, deb, nil), outputDir))

	userJSON, err := os.ReadFile(filepath.Join(outputDir, "User.json"))
	require.NoError(t, err)
	assert.JSONEq(t, testUserJSON, string(userJSON))
}

func TestDownloadAndExtractNoFieldDefinitionsErrors(t *testing.T) {
	t.Parallel()

	// a package whose jars carry no field definitions must fail loudly, not
	// succeed with an empty fields directory
	deb := buildDeb(t, []debEntry{
		{debAceJarPath, stubLauncherJar(t)},
	})
	outputDir := filepath.Join(t.TempDir(), "v10.4.57")

	err := DownloadAndExtract(serveDeb(t, deb, nil), outputDir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "api/fields")
}

func TestDownloadAndExtractNoJarsErrors(t *testing.T) {
	t.Parallel()

	deb := buildDeb(t, []debEntry{
		{"./usr/lib/unifi/lib/unrelated.txt", []byte("nope")},
	})
	outputDir := filepath.Join(t.TempDir(), "v10.4.57")

	err := DownloadAndExtract(serveDeb(t, deb, nil), outputDir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "jar")
}

func TestDownloadAndExtractFailedRunLeavesNoPartialCache(t *testing.T) {
	t.Parallel()

	// a fields jar without Setting.json fails extraction...
	incompleteJar := buildJar(t, map[string]string{
		"api/fields/User.json": testUserJSON,
	})
	badDeb := buildDeb(t, []debEntry{
		{debAceJarPath, incompleteJar},
	})
	outputDir := filepath.Join(t.TempDir(), "v10.4.57")

	err := DownloadAndExtract(serveDeb(t, badDeb, nil), outputDir)
	require.Error(t, err)

	// ...and must not leave a partial fields dir that poisons the next run
	_, statErr := os.Stat(outputDir)
	assert.True(t, os.IsNotExist(statErr), "failed extraction should not leave a partial fields dir")

	goodDeb := buildDeb(t, []debEntry{
		{debAceJarPath, fieldsJar(t)},
	})
	require.NoError(t, DownloadAndExtract(serveDeb(t, goodDeb, nil), outputDir))
	assertFieldsExtracted(t, outputDir)
}

func TestDownloadAndExtractRefreshesStaleCacheDir(t *testing.T) {
	t.Parallel()

	// an existing dir holding only a jar (a leftover from a broken run) must
	// not be treated as a valid fields cache
	outputDir := filepath.Join(t.TempDir(), "v10.4.57")
	require.NoError(t, os.MkdirAll(outputDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outputDir, "ace.jar"), stubLauncherJar(t), 0o644))

	deb := buildDeb(t, []debEntry{
		{debAceJarPath, stubLauncherJar(t)},
		{debInternalDepsJarPath, fieldsJar(t)},
	})

	require.NoError(t, DownloadAndExtract(serveDeb(t, deb, nil), outputDir))
	assertFieldsExtracted(t, outputDir)
}

func TestDownloadAndExtractSkipsDownloadWhenCached(t *testing.T) {
	t.Parallel()

	outputDir := filepath.Join(t.TempDir(), "v10.4.57")
	require.NoError(t, os.MkdirAll(outputDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outputDir, "User.json"), []byte(testUserJSON), 0o644))

	requests := 0
	deb := buildDeb(t, []debEntry{
		{debAceJarPath, fieldsJar(t)},
	})

	require.NoError(t, DownloadAndExtract(serveDeb(t, deb, &requests), outputDir))
	assert.Zero(t, requests, "cached fields dir should not trigger a download")
}
