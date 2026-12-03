// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package jsonscan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// DecodeStrict validates keys, forbids case-folded schema aliases and unknown fields,
// and decodes a single JSON document into target.
func DecodeStrict(data []byte, target any) error {
	if err := ValidateKeys(data, MaxNestingDepth); err != nil {
		return err
	}
	typ := reflect.TypeOf(target)
	if typ == nil || typ.Kind() != reflect.Pointer || reflect.ValueOf(target).IsNil() {
		return &json.InvalidUnmarshalError{Type: typ}
	}
	if err := RejectStructAliases(data, typ); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	return dec.Decode(target)
}

var jsonUnmarshalerType = reflect.TypeFor[json.Unmarshaler]()

// RejectStructAliases refuses noncanonical spellings of typed JSON struct fields.
func RejectStructAliases(data []byte, typ reflect.Type) error {
	return rejectSchemaNames(data, typ, schemaPolicy{canonical: true})
}

// RejectNonCanonicalFields combines RejectDuplicateKeys with RejectStructAliases.
func RejectNonCanonicalFields(data []byte, target any) error {
	if err := RejectDuplicateKeys(data); err != nil {
		return err
	}
	return RejectStructAliases(data, reflect.TypeOf(target))
}

type schemaPolicy struct {
	canonical           bool
	canonicalTypes      map[reflect.Type]bool
	canonicalInterfaces []reflect.Type
}

func (p schemaPolicy) selectsCanonical(typ reflect.Type) bool {
	if p.canonicalTypes[typ] {
		return true
	}
	for _, iface := range p.canonicalInterfaces {
		if typ.Implements(iface) || reflect.PointerTo(typ).Implements(iface) {
			return true
		}
	}
	return false
}

func indirectType(typ reflect.Type) reflect.Type {
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	return typ
}

func rejectSchemaNames(data []byte, typ reflect.Type, policy schemaPolicy) error {
	typ = indirectType(typ)
	if typ == nil {
		return nil
	}
	if decodesItselfUnderV2(typ) {
		return fmt.Errorf("%w: %s decodes itself differently across Go JSON decoders", ErrDuplicateKey, typ)
	}
	if policy.selectsCanonical(typ) {
		policy.canonical = true
	}
	if typ.Kind() != reflect.Struct {
		return rejectNestedNames(data, typ, policy)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil
	}
	schema := cachedStructFields(typ)
	folded := cachedFoldedFields(typ)
	hazards := cachedSchemaHazards(typ)
	if hazards.unsupported {
		return fmt.Errorf("%w: %s has a json field shape that binds differently across Go JSON decoders", ErrDuplicateKey, typ)
	}
	seen := make(map[string]string, len(fields))
	for key, value := range fields {
		if hazards.depthFolds[FoldKey(key)] {
			return fmt.Errorf("%w: %q matches fields at different embedding depths of %s", ErrDuplicateKey, key, typ)
		}
		name, field, ok := boundField(schema, folded, key)
		if !ok {
			continue
		}
		if policy.canonical && key != name {
			return fmt.Errorf("%w: %q aliases %q (case-insensitive)", ErrCaseFoldedKey, key, name)
		}
		if previous, exists := seen[name]; exists {
			return fmt.Errorf("%w: %q and %q bind %q (case-insensitive)", ErrDuplicateKey, previous, key, name)
		}
		seen[name] = key
		if err := rejectNestedNames(value, field.typ, policy); err != nil {
			return err
		}
	}
	return nil
}

func boundField(schema map[string]schemaField, folded map[string]string, key string) (string, schemaField, bool) {
	if field, ok := schema[key]; ok && !field.ambiguous {
		return key, field, true
	}
	name, ok := folded[FoldKey(key)]
	if !ok {
		return "", schemaField{}, false
	}
	return name, schema[name], true
}

func rejectNestedNames(data []byte, typ reflect.Type, policy schemaPolicy) error {
	typ = indirectType(typ)
	if typ != nil && decodesItselfUnderV2(typ) {
		return fmt.Errorf("%w: %s decodes itself differently across Go JSON decoders", ErrDuplicateKey, typ)
	}
	if typ == nil || reflect.PointerTo(typ).Implements(jsonUnmarshalerType) {
		return nil
	}
	switch typ.Kind() {
	case reflect.Struct:
		return rejectSchemaNames(data, typ, policy)
	case reflect.Slice, reflect.Array:
		if typ.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		var items []json.RawMessage
		if err := json.Unmarshal(data, &items); err != nil {
			return nil
		}
		for _, item := range items {
			if err := rejectNestedNames(item, typ.Elem(), policy); err != nil {
				return err
			}
		}
	case reflect.Map:
		var items map[string]json.RawMessage
		if err := json.Unmarshal(data, &items); err != nil {
			return nil
		}
		for _, item := range items {
			if err := rejectNestedNames(item, typ.Elem(), policy); err != nil {
				return err
			}
		}
	}
	return nil
}

type schemaField struct {
	typ       reflect.Type
	index     []int
	depth     int
	tagged    bool
	ambiguous bool
}

var structFieldCache sync.Map

func cachedStructFields(typ reflect.Type) map[string]schemaField {
	if fields, ok := structFieldCache.Load(typ); ok {
		return fields.(map[string]schemaField)
	}
	fields := structFields(typ, make(map[reflect.Type]bool))
	actual, _ := structFieldCache.LoadOrStore(typ, fields)
	return actual.(map[string]schemaField)
}

func structFields(typ reflect.Type, ancestors map[reflect.Type]bool) map[string]schemaField {
	fields := make(map[string]schemaField)
	if ancestors[typ] {
		return fields
	}
	ancestors[typ] = true
	defer delete(ancestors, typ)
	add := func(name string, candidate schemaField) {
		previous, exists := fields[name]
		if !exists || candidate.depth < previous.depth ||
			(candidate.depth == previous.depth && candidate.tagged && !previous.tagged) {
			fields[name] = candidate
		} else if candidate.depth == previous.depth && candidate.tagged == previous.tagged {
			previous.ambiguous = true
			fields[name] = previous
		}
	}
	for i := range typ.NumField() {
		field := typ.Field(i)
		tag := field.Tag.Get("json")
		if tag == "-" || (!field.IsExported() && !field.Anonymous) {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if !validFieldTag(name) {
			name = ""
		}
		embedded := field.Type
		if embedded.Kind() == reflect.Pointer {
			embedded = embedded.Elem()
		}
		if name == "" && field.Anonymous && embedded.Kind() == reflect.Struct {
			for childName, child := range structFields(embedded, ancestors) {
				child.depth++
				child.index = append([]int{i}, child.index...)
				add(childName, child)
			}
			continue
		}
		if !field.IsExported() && embedded.Kind() != reflect.Struct {
			continue
		}
		tagged := name != ""
		if !tagged {
			name = field.Name
		}
		add(name, schemaField{typ: field.Type, index: []int{i}, tagged: tagged})
	}
	return fields
}

var foldedFieldCache sync.Map

func cachedFoldedFields(typ reflect.Type) map[string]string {
	if folded, ok := foldedFieldCache.Load(typ); ok {
		return folded.(map[string]string)
	}
	schema := cachedStructFields(typ)
	folded := make(map[string]string, len(schema))
	for name, field := range schema {
		if field.ambiguous {
			continue
		}
		key := FoldKey(name)
		if previous, seen := folded[key]; !seen || slices.Compare(field.index, schema[previous].index) < 0 {
			folded[key] = name
		}
	}
	actual, _ := foldedFieldCache.LoadOrStore(typ, folded)
	return actual.(map[string]string)
}

type schemaHazards struct {
	unsupported bool
	depthFolds  map[string]bool
}

var schemaHazardCache sync.Map

func cachedSchemaHazards(typ reflect.Type) schemaHazards {
	if hazards, ok := schemaHazardCache.Load(typ); ok {
		return hazards.(schemaHazards)
	}
	hazards := schemaHazards{unsupported: hasDecoderDependentField(typ, make(map[reflect.Type]bool))}
	depths := make(map[string]int)
	for name, field := range cachedStructFields(typ) {
		if field.ambiguous {
			continue
		}
		folded := FoldKey(name)
		depth, seen := depths[folded]
		if !seen {
			depths[folded] = field.depth
			continue
		}
		if depth != field.depth {
			if hazards.depthFolds == nil {
				hazards.depthFolds = make(map[string]bool)
			}
			hazards.depthFolds[folded] = true
		}
	}
	actual, _ := schemaHazardCache.LoadOrStore(typ, hazards)
	return actual.(schemaHazards)
}

func hasDecoderDependentField(typ reflect.Type, ancestors map[reflect.Type]bool) bool {
	if ancestors[typ] {
		return false
	}
	ancestors[typ] = true
	defer delete(ancestors, typ)
	for i := range typ.NumField() {
		field := typ.Field(i)
		tag := field.Tag.Get("json")
		if tag == "-" || (!field.IsExported() && !field.Anonymous) {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		if (name != "" && !validFieldTag(name)) || hasUndocumentedTagOption(options) {
			return true
		}
		embedded := indirectType(field.Type)
		if field.Anonymous && strings.HasPrefix(embedded.PkgPath(), "encoding/json/") {
			return true
		}
		if name == "" && field.Anonymous && embedded.Kind() == reflect.Struct && hasDecoderDependentField(embedded, ancestors) {
			return true
		}
	}
	return false
}

func decodesItselfUnderV2(typ reflect.Type) bool {
	if typ == jsonNumberType {
		return false
	}
	_, ok := reflect.PointerTo(typ).MethodByName("UnmarshalJSONFrom")
	return ok
}

var jsonNumberType = reflect.TypeFor[json.Number]()

func hasUndocumentedTagOption(options string) bool {
	for _, option := range strings.Split(options, ",") {
		switch option {
		case "", "omitempty", "omitzero", "string":
		default:
			return true
		}
	}
	return false
}

func validFieldTag(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", r) && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}
