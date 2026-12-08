package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

func decodeStrict(data []byte, dest any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	if err := uniqueValue(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected trailing policy data")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(dest)
}
func uniqueValue(d *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("policy exceeds maximum nesting depth")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	v, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	keys := map[string]bool{}
	for d.More() {
		if v == '{' {
			k, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := k.(string)
			if !ok || keys[name] {
				return errors.New("invalid or duplicate policy key")
			}
			if depth == 0 && name != "nodes" {
				return errors.New("unknown top-level policy key")
			}
			keys[name] = true
		}
		if err := uniqueValue(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}
