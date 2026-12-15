package saml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"

	// maxDepth is the deepest element nesting an answer may have. A signed
	// answer nests about eight deep.
	maxDepth = 64
	// maxXMLTokens bounds an answer's tokens as the library counts them
	// (three per "<", and one), and is the bound the library is handed.
	maxXMLTokens = 50000
)

// prescan reads every token of an answer once and refuses, before the
// library parses it:
//   - a document that is not well-formed XML in UTF-8, holds no root element,
//     holds a second root element or text outside the root, nests deeper than
//     maxDepth or counts more than maxXMLTokens tokens;
//   - a root other than a SAML 2.0 protocol Response;
//   - a DOCTYPE, ENTITY or any other declaration;
//   - a comment anywhere;
//   - a processing instruction other than the XML declaration as the first
//     token;
//   - an EncryptedAssertion, in any namespace;
//   - more than one Assertion element in the SAML 2.0 assertion namespace,
//     wherever it sits;
//   - a SignatureMethod or DigestMethod, in any namespace, whose Algorithm
//     (any of them, in any namespace) names SHA-1.
//
// It only refuses: no value it reads is handed on. A document it takes is
// one the library's parser takes on its first attempt (the same decoder,
// stricter, under the library's depth and token bounds), so the library never
// falls back to inflating the bytes as a deflated document.
func prescan(doc []byte) error {
	if 3*int64(bytes.Count(doc, []byte("<")))+1 > maxXMLTokens {
		return errors.New("the answer holds too many XML tokens")
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	first, root := true, false
	depth, assertions := 0, 0
	for ; ; first = false {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("the answer is not well-formed XML: %v", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errors.New("the answer holds a DOCTYPE or other declaration")
		case xml.Comment:
			return errors.New("the answer holds a comment")
		case xml.ProcInst:
			if !first || t.Target != "xml" {
				return errors.New("the answer holds a processing instruction")
			}
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return errors.New("the answer holds text outside its root element")
			}
		case xml.EndElement:
			depth--
		case xml.StartElement:
			if depth == 0 {
				if root {
					return errors.New("the answer holds more than one root element")
				}
				if t.Name.Space != protocolSAML2 || t.Name.Local != "Response" {
					return errors.New("the answer's root is not a SAML 2.0 Response")
				}
				root = true
			}
			if depth++; depth > maxDepth {
				return errors.New("the answer nests too deep")
			}
			switch t.Name.Local {
			case "EncryptedAssertion":
				return errors.New("the answer holds an encrypted assertion")
			case "Assertion":
				if t.Name.Space == nsAssertion {
					if assertions++; assertions > 1 {
						return errors.New("the answer holds more than one assertion")
					}
				}
			case "SignatureMethod", "DigestMethod":
				for _, a := range t.Attr {
					if a.Name.Local == "Algorithm" && strings.Contains(strings.ToLower(a.Value), "sha1") {
						return errors.New("the answer is signed or digested with SHA-1")
					}
				}
			}
		}
	}
	if !root {
		return errors.New("the answer holds no element")
	}
	return nil
}
