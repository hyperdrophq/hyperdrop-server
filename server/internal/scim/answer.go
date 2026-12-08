package scim

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Meta is a resource's meta attribute (RFC 7643 § 3.1).
type Meta struct {
	ResourceType, Location string
	Created, LastModified  time.Time
}

func (m Meta) json(resourceType string) map[string]any {
	out := map[string]any{"resourceType": resourceType}
	if m.ResourceType != "" {
		out["resourceType"] = m.ResourceType
	}
	if m.Location != "" {
		out["location"] = m.Location
	}
	if !m.Created.IsZero() {
		out["created"] = m.Created.UTC().Format(time.RFC3339)
	}
	if !m.LastModified.IsZero() {
		out["lastModified"] = m.LastModified.UTC().Format(time.RFC3339)
	}
	return out
}

// UserJSON is u as a SCIM client reads it. active is always a boolean, true
// for a user whose active was never sent; an empty string attribute is left
// out; the email's type is the one it was sent with, "work" when none was.
func UserJSON(u User, m Meta) map[string]any {
	out := map[string]any{
		"schemas":  []string{SchemaUser},
		"id":       u.ID,
		"userName": u.UserName,
		"active":   u.Active == nil || *u.Active,
		"meta":     m.json("User"),
	}
	if u.ExternalID != "" {
		out["externalId"] = u.ExternalID
	}
	if u.DisplayName != "" {
		out["displayName"] = u.DisplayName
	}
	name := map[string]any{}
	for k, v := range map[string]string{"givenName": u.GivenName, "familyName": u.FamilyName, "formatted": u.Formatted} {
		if v != "" {
			name[k] = v
		}
	}
	if len(name) > 0 {
		out["name"] = name
	}
	if u.Email != "" {
		emailType := u.EmailType
		if emailType == "" {
			emailType = "work"
		}
		out["emails"] = []map[string]any{{"value": u.Email, "type": emailType, "primary": true}}
	}
	return out
}

// GroupJSON is g as a SCIM client reads it; members is false when the
// request excluded them (excludedAttributes=members).
func GroupJSON(g Group, m Meta, members bool) map[string]any {
	out := map[string]any{
		"schemas":     []string{SchemaGroup},
		"id":          g.ID,
		"displayName": g.DisplayName,
		"meta":        m.json("Group"),
	}
	if g.ExternalID != "" {
		out["externalId"] = g.ExternalID
	}
	if members {
		list := make([]map[string]any, 0, len(g.Members))
		for _, id := range g.Members {
			list = append(list, map[string]any{"value": id})
		}
		out["members"] = list
	}
	return out
}

// ListJSON is a ListResponse (RFC 7644 § 3.4.2) of one page of resources,
// total the number the query matched and start the page's 1-based index.
// The counts are JSON integers, never strings.
func ListJSON(resources []map[string]any, total, start int) map[string]any {
	if resources == nil {
		resources = []map[string]any{}
	}
	return map[string]any{
		"schemas":      []string{SchemaList},
		"totalResults": total,
		"itemsPerPage": len(resources),
		"startIndex":   start,
		"Resources":    resources,
	}
}

// WriteList answers 200 with ListJSON's ListResponse of n resources, item(i)
// making the i-th as it is written, so no more than one resource is held at
// once. An error from item stops the answer where it is and is returned:
// the status and the resources before it are already sent, so the caller
// cuts the connection rather than leave a truncated body looking whole.
func WriteList(w http.ResponseWriter, total, start, n int, item func(i int) (map[string]any, error)) error {
	head, err := json.Marshal(map[string]any{
		"schemas": []string{SchemaList}, "totalResults": total, "itemsPerPage": n, "startIndex": start,
	})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	// head is a JSON object; the Resources member goes in before its brace.
	if _, err := w.Write(append(head[:len(head)-1], `,"Resources":[`...)); err != nil {
		return err
	}
	for i := range n {
		res, err := item(i)
		if err != nil {
			return err
		}
		b, err := json.Marshal(res)
		if err != nil {
			return err
		}
		if i > 0 {
			b = append([]byte{','}, b...)
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	_, err = w.Write([]byte("]}\n"))
	return err
}

func supported(b bool) map[string]any { return map[string]any{"supported": b} }

// ServiceProviderConfig is the endpoint's configuration (RFC 7643 § 5), base
// its address ("https://<domain>/scim/v2"): PATCH and filters, no bulk, sort,
// ETags or password change, and one bearer token.
func ServiceProviderConfig(base string) map[string]any {
	base = strings.TrimSuffix(base, "/")
	return map[string]any{
		"schemas":        []string{SchemaServiceProviderConfig},
		"patch":          supported(true),
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": MaxCount},
		"changePassword": supported(false),
		"sort":           supported(false),
		"etag":           supported(false),
		"authenticationSchemes": []map[string]any{{
			"type":        "oauthbearertoken",
			"name":        "Bearer token",
			"description": "The token HyperDrop shows once when an administrator connects the directory, sent as Authorization: Bearer <token>.",
			"primary":     true,
		}},
		"meta": map[string]any{"resourceType": "ServiceProviderConfig", "location": base + "/ServiceProviderConfig"},
	}
}

// ResourceTypes is the list of the two resource types the endpoint serves
// (RFC 7643 § 6), base its address.
func ResourceTypes(base string) map[string]any {
	base = strings.TrimSuffix(base, "/")
	rt := func(name, endpoint, description, schema string) map[string]any {
		return map[string]any{
			"schemas":     []string{SchemaResourceType},
			"id":          name,
			"name":        name,
			"endpoint":    endpoint,
			"description": description,
			"schema":      schema,
			"meta":        map[string]any{"resourceType": "ResourceType", "location": base + "/ResourceTypes/" + name},
		}
	}
	return ListJSON([]map[string]any{
		rt("User", "/Users", "A person in the directory", SchemaUser),
		rt("Group", "/Groups", "A group of people in the directory", SchemaGroup),
	}, 2, 1)
}

// attribute is one attribute definition of a schema (RFC 7643 § 7).
func attribute(name, typ string, required, multi bool, uniqueness string, sub ...map[string]any) map[string]any {
	a := map[string]any{
		"name":        name,
		"type":        typ,
		"multiValued": multi,
		"required":    required,
		"caseExact":   false,
		"mutability":  "readWrite",
		"returned":    "default",
		"uniqueness":  uniqueness,
	}
	if len(sub) > 0 {
		a["subAttributes"] = sub
	}
	return a
}

// Schemas is the list of the attribute definitions this server reads of a
// user and a group (RFC 7643 § 7), base the endpoint's address.
func Schemas(base string) map[string]any {
	base = strings.TrimSuffix(base, "/")
	schema := func(id, name string, attrs ...map[string]any) map[string]any {
		return map[string]any{
			"schemas":    []string{SchemaSchema},
			"id":         id,
			"name":       name,
			"attributes": attrs,
			"meta":       map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + id},
		}
	}
	return ListJSON([]map[string]any{
		schema(SchemaUser, "User",
			attribute("userName", "string", true, false, "server"),
			attribute("name", "complex", false, false, "none",
				attribute("givenName", "string", false, false, "none"),
				attribute("familyName", "string", false, false, "none"),
				attribute("formatted", "string", false, false, "none")),
			attribute("displayName", "string", false, false, "none"),
			attribute("emails", "complex", false, true, "none",
				attribute("value", "string", false, false, "none"),
				attribute("type", "string", false, false, "none"),
				attribute("primary", "boolean", false, false, "none")),
			attribute("active", "boolean", false, false, "none")),
		schema(SchemaGroup, "Group",
			attribute("displayName", "string", true, false, "none"),
			attribute("members", "complex", false, true, "none",
				attribute("value", "string", false, false, "none"))),
	}, 2, 1)
}

// Write answers v as JSON with SCIM's media type.
func Write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError answers e in RFC 7644 § 3.12's shape: status as a string,
// scimType only when e has one, and a detail (the status text when e has
// none).
func WriteError(w http.ResponseWriter, e *Error) {
	detail := e.Detail
	if detail == "" {
		detail = http.StatusText(e.Status)
	}
	body := map[string]any{
		"schemas": []string{SchemaError},
		"status":  strconv.Itoa(e.Status),
		"detail":  detail,
	}
	if e.Type != "" {
		body["scimType"] = e.Type
	}
	Write(w, e.Status, body)
}
