// Independent Go differential oracle for MoonSAML using github.com/russellhaering/goxmldsig.
// Executed in CI (ubuntu-latest) against the compiled MoonSAML CLI binary.
package main

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

func resolveCLI() []string {
	if env := os.Getenv("MOONSAML_CLI"); env != "" {
		if strings.HasSuffix(env, ".js") || strings.HasSuffix(env, ".mjs") || strings.HasSuffix(env, ".cjs") {
			return []string{"node", env}
		}
		return []string{env}
	}
	// Note: moon build --target native produces `.exe` suffix on Linux/macOS/Windows alike.
	candidates := []string{
		filepath.Join("..", "..", "_build", "native", "release", "build", "cmd", "moonsaml", "moonsaml.exe"),
		filepath.Join("..", "..", "_build", "native", "debug", "build", "cmd", "moonsaml", "moonsaml.exe"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return []string{c}
		}
	}
	return []string{"moon", "run", "cmd/moonsaml", "--"}
}

func callMoonSAML(cli []string, payload map[string]any) map[string]any {
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	args := append(append([]string{}, cli[1:]...), "eval-json", string(raw))
	cmd := exec.Command(cli[0], args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("moonsaml CLI failed: %v\noutput: %s", err, string(out)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var resp map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(lines[len(lines)-1])), &resp); err != nil {
		panic(fmt.Sprintf("invalid JSON from moonsaml: %v\nraw: %s", err, string(out)))
	}
	return resp
}

func main() {
	cli := resolveCLI()
	ks := dsig.RandomKeyStoreForTest()
	privKey, certDER, err := ks.GetKeyPair()
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		panic(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	certB64 := base64.StdEncoding.EncodeToString(certDER)
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		panic(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))

	// 1. Exc-C14N cross-check (goxmldsig canonicalizer vs MoonSAML)
	sampleC14n := `<n0:pdu xmlns:n0="http://a.ex" xmlns:n1="http://b.ex" xmlns:u="http://unused.ex" z="1" a="2"><n1:item k="v"/></n0:pdu>`
	c14nDoc := etree.NewDocument()
	if err := c14nDoc.ReadFromString(sampleC14n); err != nil {
		panic(err)
	}
	goCanon, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(c14nDoc.Root())
	if err != nil {
		panic(err)
	}
	c14nRes := callMoonSAML(cli, map[string]any{
		"op":   "c14n",
		"xml":  sampleC14n,
		"mode": "exclusive",
	})
	if ok, _ := c14nRes["ok"].(bool); !ok || c14nRes["canonical_xml"] != string(goCanon) {
		panic(fmt.Sprintf("Exc-C14N mismatch:\n  goxmldsig: %q\n  moonsaml : %#v", string(goCanon), c14nRes))
	}

	// 2. Direction A: goxmldsig signs -> MoonSAML verifies
	rawXML := `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_go_a1" Version="2.0"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:Subject><saml:NameID>alice@example.com</saml:NameID></saml:Subject></saml:Assertion>`
	docA := etree.NewDocument()
	if err := docA.ReadFromString(rawXML); err != nil {
		panic(err)
	}
	signingCtx := dsig.NewDefaultSigningContext(ks)
	signingCtx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signingCtx.IdAttribute = "ID"
	if err := signingCtx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		panic(err)
	}
	signedEl, err := signingCtx.SignEnveloped(docA.Root())
	if err != nil {
		panic(err)
	}
	outDocA := etree.NewDocument()
	outDocA.SetRoot(signedEl)
	signedXMLA, err := outDocA.WriteToString()
	if err != nil {
		panic(err)
	}
	verA := callMoonSAML(cli, map[string]any{
		"op":       "verify_dsig",
		"xml":      signedXMLA,
		"cert_pem": certPEM,
	})
	if ok, _ := verA["ok"].(bool); !ok {
		panic(fmt.Sprintf("goxmldsig -> MoonSAML verify failed: %#v", verA))
	}

	// 3. Direction B: MoonSAML signs -> goxmldsig verifies
	signB := callMoonSAML(cli, map[string]any{
		"op":              "sign_enveloped",
		"xml":             rawXML,
		"target_id":       "_go_a1",
		"private_key_pem": privPEM,
		"sig_alg":         "rsa-sha256",
		"digest_alg":      "sha256",
		"cert_b64":        certB64,
	})
	if ok, _ := signB["ok"].(bool); !ok {
		panic(fmt.Sprintf("MoonSAML sign_enveloped failed: %#v", signB))
	}
	docB := etree.NewDocument()
	if err := docB.ReadFromString(signB["signed_xml"].(string)); err != nil {
		panic(err)
	}
	valCtx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{
		Roots: []*x509.Certificate{cert},
	})
	valCtx.IdAttribute = "ID"
	validated, err := valCtx.Validate(docB.Root())
	if err != nil {
		panic(fmt.Sprintf("MoonSAML -> goxmldsig validate failed: %v", err))
	}
	if validated.SelectAttrValue("ID", "") != "_go_a1" {
		panic("goxmldsig validated unexpected element ID")
	}

	fmt.Println("GO XML-DSIG ORACLE PASS: Exc-C14N + goxmldsig->MoonSAML + MoonSAML->goxmldsig ALL PASSED")
}
