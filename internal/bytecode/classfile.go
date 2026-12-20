package bytecode

import (
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"unicode"
)

const javaClassMagic uint32 = 0xCAFEBABE

// ClassInfo contains static analysis metadata extracted from a single JVM .class file.
type ClassInfo struct {
	ThisClass              string
	SuperClass             string
	Interfaces             []string
	MajorVersion           uint16
	ReferencedClasses      []string
	StringLiterals         []string
	Utf8Entries            []string
	MethodNames            []string
	HasMixinAnnotation     bool
	HasInjectionAnnotation bool
	HasClinitDecryptor     bool
	IsObfuscatedName       bool
	MaxStringEntropy       float64
	HighEntropyStrings     int
}

type cpEntry struct {
	tag   byte
	utf8  string
	idx1  uint16
	idx2  uint16
}

// ParseClass parses a raw JVM .class byte slice without executing any bytecode.
func ParseClass(data []byte) (*ClassInfo, error) {
	if len(data) < 24 {
		return nil, errors.New("class file too short")
	}
	if binary.BigEndian.Uint32(data[0:4]) != javaClassMagic {
		return nil, errors.New("invalid class magic")
	}

	info := &ClassInfo{
		MajorVersion: binary.BigEndian.Uint16(data[6:8]),
	}

	cpCount := int(binary.BigEndian.Uint16(data[8:10]))
	if cpCount < 1 {
		return nil, errors.New("invalid constant pool count")
	}

	pool := make([]cpEntry, cpCount)
	pos := 10

	for i := 1; i < cpCount; i++ {
		if pos >= len(data) {
			return nil, errors.New("unexpected EOF in constant pool")
		}
		tag := data[pos]
		pos++

		switch tag {
		case 1: // CONSTANT_Utf8
			if pos+2 > len(data) {
				return nil, errors.New("unexpected EOF reading utf8 length")
			}
			l := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			pos += 2
			if pos+l > len(data) {
				return nil, errors.New("unexpected EOF reading utf8 bytes")
			}
			s := string(data[pos : pos+l])
			pos += l
			pool[i] = cpEntry{tag: tag, utf8: s}
			info.Utf8Entries = append(info.Utf8Entries, s)

		case 3, 4: // Integer, Float
			pos += 4
			pool[i] = cpEntry{tag: tag}

		case 5, 6: // Long, Double (occupies two constant pool slots per JVM spec)
			pos += 8
			pool[i] = cpEntry{tag: tag}
			i++

		case 7, 8, 16, 19, 20: // Class, String, MethodType, Module, Package
			if pos+2 > len(data) {
				return nil, errors.New("unexpected EOF in u2 cp entry")
			}
			idx := binary.BigEndian.Uint16(data[pos : pos+2])
			pos += 2
			pool[i] = cpEntry{tag: tag, idx1: idx}

		case 9, 10, 11, 12, 17, 18: // Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic, InvokeDynamic
			if pos+4 > len(data) {
				return nil, errors.New("unexpected EOF in u4 cp entry")
			}
			idx1 := binary.BigEndian.Uint16(data[pos : pos+2])
			idx2 := binary.BigEndian.Uint16(data[pos+2 : pos+4])
			pos += 4
			pool[i] = cpEntry{tag: tag, idx1: idx1, idx2: idx2}

		case 15: // MethodHandle
			pos += 3
			pool[i] = cpEntry{tag: tag}

		default:
			// Unknown or corrupted tag; return what we have extracted so far gracefully.
			finalizeConstantPool(info, pool)
			return info, nil
		}
	}

	finalizeConstantPool(info, pool)

	// access_flags (2), this_class (2), super_class (2), interfaces_count (2)
	if pos+8 > len(data) {
		return info, nil
	}
	pos += 2 // access_flags
	thisIdx := binary.BigEndian.Uint16(data[pos : pos+2])
	pos += 2
	superIdx := binary.BigEndian.Uint16(data[pos : pos+2])
	pos += 2
	ifCount := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2

	info.ThisClass = resolveClass(pool, thisIdx)
	info.SuperClass = resolveClass(pool, superIdx)
	info.IsObfuscatedName = DetectObfuscatedClassName(info.ThisClass)

	for i := 0; i < ifCount && pos+2 <= len(data); i++ {
		idx := binary.BigEndian.Uint16(data[pos : pos+2])
		pos += 2
		if name := resolveClass(pool, idx); name != "" {
			info.Interfaces = append(info.Interfaces, name)
		}
	}

	// Skip fields
	if pos+2 > len(data) {
		return info, nil
	}
	fieldsCount := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	for i := 0; i < fieldsCount; i++ {
		nextPos, ok := skipMember(data, pos)
		if !ok {
			return info, nil
		}
		pos = nextPos
	}

	// Inspect methods (extract names and inspect <clinit> for XOR/shift string decryption loops)
	if pos+2 > len(data) {
		return info, nil
	}
	methodsCount := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	for i := 0; i < methodsCount; i++ {
		if pos+8 > len(data) {
			break
		}
		nameIdx := binary.BigEndian.Uint16(data[pos+2 : pos+4])
		attrCount := int(binary.BigEndian.Uint16(data[pos+6 : pos+8]))
		pos += 8

		methodName := resolveUtf8(pool, nameIdx)
		if methodName != "" {
			info.MethodNames = append(info.MethodNames, methodName)
		}

		for a := 0; a < attrCount; a++ {
			if pos+6 > len(data) {
				return info, nil
			}
			attrNameIdx := binary.BigEndian.Uint16(data[pos : pos+2])
			attrLen := int(binary.BigEndian.Uint32(data[pos+2 : pos+6]))
			pos += 6
			if attrLen < 0 || pos+attrLen > len(data) {
				return info, nil
			}
			attrBytes := data[pos : pos+attrLen]
			pos += attrLen

			if methodName == "<clinit>" && resolveUtf8(pool, attrNameIdx) == "Code" {
				if hasStringDecryptorPattern(attrBytes) {
					info.HasClinitDecryptor = true
				}
			}
		}
	}

	return info, nil
}

func finalizeConstantPool(info *ClassInfo, pool []cpEntry) {
	seenClass := make(map[string]struct{}, 32)
	for _, e := range pool {
		switch e.tag {
		case 7: // CONSTANT_Class
			name := resolveUtf8(pool, e.idx1)
			if name != "" {
				if _, exists := seenClass[name]; !exists {
					seenClass[name] = struct{}{}
					info.ReferencedClasses = append(info.ReferencedClasses, name)
				}
			}
		case 8: // CONSTANT_String
			s := resolveUtf8(pool, e.idx1)
			if s != "" {
				info.StringLiterals = append(info.StringLiterals, s)
				if len(s) >= 16 && !isLikelyPathOrURL(s) {
					ent := ShannonEntropy(s)
					if ent > info.MaxStringEntropy {
						info.MaxStringEntropy = ent
					}
					if ent >= 4.75 {
						info.HighEntropyStrings++
					}
				}
			}
		case 1: // CONSTANT_Utf8
			if strings.Contains(e.utf8, "org/spongepowered/asm/mixin/Mixin") {
				info.HasMixinAnnotation = true
			}
			if strings.Contains(e.utf8, "org/spongepowered/asm/mixin/injection/") {
				info.HasInjectionAnnotation = true
			}
		}
	}
}

func resolveUtf8(pool []cpEntry, idx uint16) string {
	i := int(idx)
	if i <= 0 || i >= len(pool) {
		return ""
	}
	if pool[i].tag == 1 {
		return pool[i].utf8
	}
	return ""
}

func resolveClass(pool []cpEntry, idx uint16) string {
	i := int(idx)
	if i <= 0 || i >= len(pool) {
		return ""
	}
	if pool[i].tag == 7 {
		return resolveUtf8(pool, pool[i].idx1)
	}
	return ""
}

func skipMember(data []byte, pos int) (int, bool) {
	if pos+8 > len(data) {
		return pos, false
	}
	attrCount := int(binary.BigEndian.Uint16(data[pos+6 : pos+8]))
	pos += 8
	for a := 0; a < attrCount; a++ {
		if pos+6 > len(data) {
			return pos, false
		}
		attrLen := int(binary.BigEndian.Uint32(data[pos+2 : pos+6]))
		pos += 6
		if attrLen < 0 || pos+attrLen > len(data) {
			return pos, false
		}
		pos += attrLen
	}
	return pos, true
}

// hasStringDecryptorPattern checks a <clinit> Code attribute for classic Java obfuscator
// string decryption loops (ZKM, Allatori, Stringer, Skidfuscator): dense XOR + array store ops.
func hasStringDecryptorPattern(codeAttr []byte) bool {
	if len(codeAttr) < 12 {
		return false
	}
	codeLen := int(binary.BigEndian.Uint32(codeAttr[4:8]))
	if codeLen <= 0 || 8+codeLen > len(codeAttr) {
		return false
	}
	code := codeAttr[8 : 8+codeLen]
	xorCount := 0
	arrayStoreCount := 0
	for _, op := range code {
		switch op {
		case 0x82, 0x83: // ixor, lxor
			xorCount++
		case 0x54, 0x55: // bastore, castore
			arrayStoreCount++
		}
	}
	return xorCount >= 3 && arrayStoreCount >= 2
}

// ShannonEntropy computes Shannon entropy in bits per byte.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var freq [256]int
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func isLikelyPathOrURL(s string) bool {
	return strings.HasPrefix(s, "http://") ||
		strings.HasPrefix(s, "https://") ||
		strings.Contains(s, "minecraft:") ||
		strings.Contains(s, "fabric.") ||
		strings.Contains(s, "net/minecraft/") ||
		strings.Contains(s, "META-INF/")
}

// DetectObfuscatedClassName flags class names typical of ProGuard/ZKM/Allatori/Skidfuscator/Branchlock.
func DetectObfuscatedClassName(internalName string) bool {
	if internalName == "" {
		return false
	}
	// Ignore inner-class synthetic numbers like Foo$1
	base := internalName
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	if idx := strings.IndexByte(base, '$'); idx > 0 {
		base = base[:idx]
	}

	// Single or two-letter top-level class name in root or tiny package
	if len(base) <= 2 && !strings.HasPrefix(internalName, "net/minecraft/") {
		// Check if package segments are also tiny or empty
		parts := strings.Split(internalName, "/")
		shortSegs := 0
		for _, p := range parts {
			if len(p) <= 2 {
				shortSegs++
			}
		}
		if len(parts) == 1 || shortSegs >= 2 {
			return true
		}
	}

	// Non-ASCII, whitespace, or control chars in JVM class name (heavy obfuscator trick)
	for _, r := range internalName {
		if r > 127 || unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}

	// Lookalike IlIlIl / l1l1l1 / Oo00Oo patterns (length >= 6)
	if len(base) >= 6 {
		if onlyCharsFrom(base, "Il1|") || onlyCharsFrom(base, "Oo0") || onlyCharsFrom(base, "iIlL") {
			return true
		}
	}

	return false
}

func onlyCharsFrom(s, charset string) bool {
	for i := 0; i < len(s); i++ {
		if strings.IndexByte(charset, s[i]) < 0 {
			return false
		}
	}
	return true
}
