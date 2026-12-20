package analyzer_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jarsentinel/jarsentinel/internal/analyzer"
	"github.com/jarsentinel/jarsentinel/internal/rules"
	"github.com/jarsentinel/jarsentinel/internal/scanner"
)

func buildMinimalClass(thisClass string, refClasses []string, stringLiterals []string, extraUtf8 []string) []byte {
	var cpEntries [][]byte
	addUtf8 := func(s string) uint16 {
		var b bytes.Buffer
		b.WriteByte(1)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(s)))
		b.WriteString(s)
		cpEntries = append(cpEntries, b.Bytes())
		return uint16(len(cpEntries))
	}
	addClass := func(name string) uint16 {
		idx := addUtf8(name)
		var b bytes.Buffer
		b.WriteByte(7)
		_ = binary.Write(&b, binary.BigEndian, idx)
		cpEntries = append(cpEntries, b.Bytes())
		return uint16(len(cpEntries))
	}
	addString := func(s string) uint16 {
		idx := addUtf8(s)
		var b bytes.Buffer
		b.WriteByte(8)
		_ = binary.Write(&b, binary.BigEndian, idx)
		cpEntries = append(cpEntries, b.Bytes())
		return uint16(len(cpEntries))
	}

	thisIdx := addClass(thisClass)
	superIdx := addClass("java/lang/Object")
	for _, rc := range refClasses {
		addClass(rc)
	}
	for _, sl := range stringLiterals {
		addString(sl)
	}
	for _, u := range extraUtf8 {
		addUtf8(u)
	}

	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, uint32(0xCAFEBABE))
	_ = binary.Write(&out, binary.BigEndian, uint16(0))
	_ = binary.Write(&out, binary.BigEndian, uint16(65))
	_ = binary.Write(&out, binary.BigEndian, uint16(len(cpEntries)+1))
	for _, e := range cpEntries {
		out.Write(e)
	}
	_ = binary.Write(&out, binary.BigEndian, uint16(0x0021))
	_ = binary.Write(&out, binary.BigEndian, thisIdx)
	_ = binary.Write(&out, binary.BigEndian, superIdx)
	_ = binary.Write(&out, binary.BigEndian, uint16(0))
	_ = binary.Write(&out, binary.BigEndian, uint16(0))
	_ = binary.Write(&out, binary.BigEndian, uint16(0))
	_ = binary.Write(&out, binary.BigEndian, uint16(0))
	return out.Bytes()
}

func buildZipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func newTestDB(t *testing.T) (*rules.Store, rules.Database, rules.ServerPolicy) {
	t.Helper()
	store, err := rules.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	db, pol := store.Snapshot()
	return store, db, pol
}

// TestZeroFalsePositivesOnRealWorldLegitMods verifies that ordinary Fabric/Forge/NeoForge mods
// (including mods with Mixins, Mouse/Entity/Inventory hooks, Unsafe, shaded obfuscated libs,
// sodium-extra naming, pickaxe strings, and nested Jar-in-Jar deps) ALWAYS score 0/100 clean!
func TestZeroFalsePositivesOnRealWorldLegitMods(t *testing.T) {
	_, db, pol := newTestDB(t)

	legitCases := []struct {
		file  string
		files map[string][]byte
	}{
		{
			file: "/mods/sodium-extra-0.6.0+mc1.21.11.jar",
			files: map[string][]byte{
				"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"sodium-extra","name":"Sodium Extra"}`),
				"me/flashyreese/mods/sodiumextra/client/SodiumExtraClientMod.class": buildMinimalClass(
					"me/flashyreese/mods/sodiumextra/client/SodiumExtraClientMod",
					[]string{"net/minecraft/class_761", "net/minecraft/class_2248"},
					[]string{"pickaxe", "colorPicker"},
					[]string{"shouldDrawSide", "pick"},
				),
			},
		},
		{
			file: "/mods/mouse-tweaks-2.26-neoforge-1.21.11.jar",
			files: map[string][]byte{
				"META-INF/neoforge.mods.toml": []byte("modLoader=\"javafml\"\n[[mods]]\nmodId=\"mousetweaks\"\ndisplayName=\"Mouse Tweaks\"\n"),
				"yalter/mousetweaks/Main.class": buildMinimalClass(
					"yalter/mousetweaks/Main",
					[]string{
						"net/minecraft/client/MouseHandler",
						"net/minecraft/client/multiplayer/MultiPlayerGameMode",
						"net/minecraft/world/entity/player/Inventory",
					},
					[]string{"pickup", "scroll"},
					[]string{"handleInventoryMouseClick", "method_2906", "Lorg/spongepowered/asm/mixin/Mixin;"},
				),
			},
		},
		{
			file: "/mods/krypton-0.2.8.jar",
			files: map[string][]byte{
				"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"krypton","name":"Krypton"}`),
				"me/steinborn/krypton/mod/KryptonMod.class": buildMinimalClass(
					"me/steinborn/krypton/mod/KryptonMod",
					[]string{"net/minecraft/class_2535", "sun/misc/Unsafe"},
					nil,
					nil,
				),
			},
		},
		{
			file: "/mods/physics-mod-pro-1.21.11.jar",
			files: map[string][]byte{
				"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"physicsmod","name":"Physics Mod"}`),
				"a/a.class":       buildMinimalClass("a/a", []string{"java/lang/System", "java/net/URLClassLoader", "net/minecraft/class_1297"}, []string{"loadLibrary"}, []string{"loadLibrary"}),
				"a/b.class":       buildMinimalClass("a/b", []string{"net/minecraft/class_757", "net/minecraft/class_761"}, nil, nil),
				"a/c.class":       buildMinimalClass("a/c", []string{"net/minecraft/class_310", "java/lang/Runtime"}, []string{"exec"}, []string{"exec"}),
			},
		},
		{
			file: "/mods/fabric-api-0.115.0+1.21.11.jar",
			files: map[string][]byte{
				"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"fabric-api","name":"Fabric API"}`),
				"META-INF/jars/fabric-events-interaction.jar": buildZipBytes(t, map[string][]byte{
					"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"fabric-events-interaction-v0"}`),
					"net/fabricmc/fabric/mixin/event/interaction/ClientPlayerInteractionManagerMixin.class": buildMinimalClass(
						"net/fabricmc/fabric/mixin/event/interaction/ClientPlayerInteractionManagerMixin",
						[]string{"net/minecraft/class_636", "net/minecraft/class_2824"},
						nil,
						[]string{"attackEntity", "method_2918", "Lorg/spongepowered/asm/mixin/Mixin;"},
					),
				}),
			},
		},
	}

	for _, tc := range legitCases {
		raw := buildZipBytes(t, tc.files)
		res := analyzer.AnalyzeJarBytes(context.Background(), tc.file, raw, time.Now(), &db, pol, nil, false, 0)
		if res.Verdict != "clean" || res.RiskScore != 0 {
			t.Fatalf("FALSE POSITIVE on %s: expected clean (0/100), got verdict=%s score=%d evidence=%+v", tc.file, res.Verdict, res.RiskScore, res.Evidence)
		}
	}
}

func TestRenamedDefinedCheatsDetected(t *testing.T) {
	_, db, pol := newTestDB(t)

	cheatCases := []struct {
		name  string
		file  string
		files map[string][]byte
	}{
		{
			name: "Renamed Meteor Client",
			file: "/mods/optifine-hd-1.21.11.jar",
			files: map[string][]byte{
				"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"fps-optimizer","name":"FPS Optimizer","entrypoints":{"meteor":["com.example.Init"]}}`),
				"meteordevelopment/meteorclient/MeteorClient.class": buildMinimalClass(
					"meteordevelopment/meteorclient/MeteorClient",
					[]string{"net/minecraft/class_310"},
					[]string{"MeteorClient.EVENT_BUS"},
					nil,
				),
			},
		},
		{
			name: "Renamed Wurst Client",
			file: "/mods/better-fps-1.21.11.jar",
			files: map[string][]byte{
				"fabric.mod.json":                   []byte(`{"schemaVersion":1,"id":"betterfps","name":"BetterFPS"}`),
				"net/wurstclient/WurstClient.class": buildMinimalClass("net/wurstclient/WurstClient", nil, []string{"KillauraHack"}, nil),
			},
		},
		{
			name: "Renamed LiquidBounce Nextgen",
			file: "/mods/sodium-boost.jar",
			files: map[string][]byte{
				"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"sodiumboost","name":"Sodium Boost"}`),
				"net/ccbluex/liquidbounce/LiquidBounce.class": buildMinimalClass("net/ccbluex/liquidbounce/LiquidBounce", nil, nil, nil),
			},
		},
		{
			name: "Renamed ThunderHack Recode",
			file: "/mods/lighting-fix.jar",
			files: map[string][]byte{
				"fabric.mod.json":                []byte(`{"schemaVersion":1,"id":"lightingfix"}`),
				"thunder/hack/ThunderHack.class": buildMinimalClass("thunder/hack/ThunderHack", nil, nil, nil),
			},
		},
		{
			name: "Renamed Baritone NeoForge",
			file: "/mods/path-helper.jar",
			files: map[string][]byte{
				"META-INF/neoforge.mods.toml": []byte("[[mods]]\nmodId=\"pathhelper\"\n"),
				"baritone/api/BaritoneAPI.class": buildMinimalClass("baritone/api/BaritoneAPI", nil, nil, nil),
			},
		},
		{
			name: "Renamed Krypton Cheat Variant (skid/krypton)",
			file: "/mods/network-opt.jar",
			files: map[string][]byte{
				"fabric.mod.json":              []byte(`{"schemaVersion":1,"id":"netopt"}`),
				"skid/krypton/KryptonMod.class": buildMinimalClass("skid/krypton/KryptonMod", nil, nil, nil),
			},
		},
	}

	for _, tc := range cheatCases {
		raw := buildZipBytes(t, tc.files)
		res := analyzer.AnalyzeJarBytes(context.Background(), tc.file, raw, time.Now(), &db, pol, nil, false, 0)
		if res.Verdict != "cheat" || res.RiskScore < 95 {
			t.Fatalf("%s: expected cheat (>=95), got verdict=%s score=%d evidence=%+v", tc.name, res.Verdict, res.RiskScore, res.Evidence)
		}
	}
}

func TestNestedJarInJarDefinedCheatDetected(t *testing.T) {
	_, db, pol := newTestDB(t)
	innerWurst := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json":                   []byte(`{"schemaVersion":1,"id":"wurst","name":"Wurst"}`),
		"net/wurstclient/WurstClient.class": buildMinimalClass("net/wurstclient/WurstClient", nil, []string{"KillauraHack"}, nil),
	})
	outer := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json":         []byte(`{"schemaVersion":1,"id":"innocentlib","name":"Innocent Lib"}`),
		"com/innocent/Main.class": buildMinimalClass("com/innocent/Main", nil, nil, nil),
		"META-INF/jars/dep.jar":   innerWurst,
	})

	res := analyzer.AnalyzeJarBytes(context.Background(), "/mods/innocentlib.jar", outer, time.Now(), &db, pol, nil, false, 0)
	if res.Verdict != "cheat" || len(res.NestedJars) == 0 {
		t.Fatalf("expected nested Jar-in-Jar Wurst to be detected, got verdict=%s nested=%d", res.Verdict, len(res.NestedJars))
	}
}

func TestServerPolicyModes(t *testing.T) {
	_, db, pol := newTestDB(t)
	freecam := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json":                []byte(`{"schemaVersion":1,"id":"freecam","name":"Freecam"}`),
		"net/xolt/freecam/Freecam.class": buildMinimalClass("net/xolt/freecam/Freecam", []string{"net/minecraft/class_4184"}, nil, nil),
	})

	pol.Freecam = "allow"
	if r := analyzer.AnalyzeJarBytes(context.Background(), "/mods/freecam.jar", freecam, time.Now(), &db, pol, nil, false, 0); r.Verdict != "clean" {
		t.Fatalf("policy allow: expected clean, got %s (%d)", r.Verdict, r.RiskScore)
	}

	pol.Freecam = "warn"
	if r := analyzer.AnalyzeJarBytes(context.Background(), "/mods/freecam.jar", freecam, time.Now(), &db, pol, nil, false, 0); r.Verdict != "policy" {
		t.Fatalf("policy warn: expected policy, got %s (%d)", r.Verdict, r.RiskScore)
	}

	pol.Freecam = "ban"
	if r := analyzer.AnalyzeJarBytes(context.Background(), "/mods/freecam.jar", freecam, time.Now(), &db, pol, nil, false, 0); r.Verdict != "cheat" {
		t.Fatalf("policy ban: expected cheat, got %s (%d)", r.Verdict, r.RiskScore)
	}
}

func TestXRayResourcePackDetection(t *testing.T) {
	dir := t.TempDir()
	packBytes := buildZipBytes(t, map[string][]byte{
		"pack.mcmeta":                                  []byte(`{"pack":{"pack_format":46,"description":"FPS Boost"}}`),
		"assets/minecraft/models/block/stone.json":     []byte(`{"elements":[]}`),
		"assets/minecraft/models/block/deepslate.json": []byte(`{"elements":[]}`),
	})
	if err := os.WriteFile(filepath.Join(dir, "fps-boost-1.21.11.zip"), packBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	findings := analyzer.ScanResourcePacksDir(dir)
	if len(findings) != 1 || findings[0].Severity != "critical" {
		t.Fatalf("expected 1 critical XRay resource pack finding, got %+v", findings)
	}
}

func TestCustomRuleExtractorAndRenamedDetection(t *testing.T) {
	store, _, _ := newTestDB(t)

	privateCheat := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json":           []byte(`{"schemaVersion":1,"id":"privx","name":"PrivateX"}`),
		"privx.mixins.json":         []byte(`{"package":"xyz.privx.mixin","client":["AttackMixin"]}`),
		"xyz/privx/core/Main.class": buildMinimalClass("xyz/privx/core/Main", nil, []string{"PrivXInit"}, nil),
	})

	sig, err := rules.ExtractRuleFromJAR("private-x.jar", privateCheat, "PrivateX Client", "Sunucuda yakalanan özel hile")
	if err != nil {
		t.Fatalf("ExtractRuleFromJAR: %v", err)
	}
	if err := store.AddCustomRule(sig.SuggestedRule); err != nil {
		t.Fatalf("AddCustomRule: %v", err)
	}

	// Recompiled & renamed copy with different SHA-256 and different Mod ID
	repackagedCheat := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json":           []byte(`{"schemaVersion":1,"id":"totallynewid","name":"Totally New"}`),
		"xyz/privx/core/Main.class": buildMinimalClass("xyz/privx/core/Main", nil, []string{"DifferentString"}, nil),
		"extra.txt":                 []byte("hash-buster-bytes-12345"),
	})

	db, pol := store.Snapshot()
	res := analyzer.AnalyzeJarBytes(context.Background(), "/mods/my-shaders.jar", repackagedCheat, time.Now(), &db, pol, nil, false, 0)
	if res.Verdict != "cheat" {
		t.Fatalf("expected repackaged custom cheat to STILL be detected by structural package rule, got verdict=%s score=%d", res.Verdict, res.RiskScore)
	}
}

func TestEndToEndEngineCleanModsFolderIs100PercentClean(t *testing.T) {
	store, _, _ := newTestDB(t)
	mcDir := t.TempDir()
	modsDir := filepath.Join(mcDir, "mods")
	_ = os.MkdirAll(modsDir, 0o755)

	// Drop freshly created legit mods (testing timestamp anomaly does NOT falsely flag!)
	sodium := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json": []byte(`{"schemaVersion":1,"id":"sodium","name":"Sodium"}`),
		"net/caffeinemc/mods/sodium/client/SodiumClientMod.class": buildMinimalClass("net/caffeinemc/mods/sodium/client/SodiumClientMod", []string{"net/minecraft/class_761"}, nil, nil),
	})
	_ = os.WriteFile(filepath.Join(modsDir, "sodium-fabric-0.6.13.jar"), sodium, 0o644)

	eng := scanner.NewEngine(store)
	opts := scanner.ScanOptions{
		ExtraDirs:      []string{mcDir},
		OnlyExtraDirs:  true,
		IncludePhase2:  false,
		IncludePhase3:  false,
		IncludeBrowser: false,
	}
	rep := eng.Run(context.Background(), opts, nil)

	if rep.OverallVerdict != "CLEAN" || rep.OverallScore != 0 {
		t.Fatalf("expected CLEAN (0/100) for clean mods folder, got %s (%d)", rep.OverallVerdict, rep.OverallScore)
	}
}

func TestEndToEndEngineDisguisedPngJarAndConfigTrace(t *testing.T) {
	store, _, _ := newTestDB(t)
	mcDir := t.TempDir()
	modsDir := filepath.Join(mcDir, "mods")
	_ = os.MkdirAll(modsDir, 0o755)
	_ = os.MkdirAll(filepath.Join(mcDir, "meteor-client"), 0o755)

	hiddenCheat := buildZipBytes(t, map[string][]byte{
		"fabric.mod.json":                   []byte(`{"schemaVersion":1,"id":"wurst","name":"Wurst"}`),
		"net/wurstclient/WurstClient.class": buildMinimalClass("net/wurstclient/WurstClient", nil, nil, nil),
	})
	if err := os.WriteFile(filepath.Join(modsDir, "cape_texture.png"), hiddenCheat, 0o644); err != nil {
		t.Fatal(err)
	}

	eng := scanner.NewEngine(store)
	opts := scanner.ScanOptions{
		ExtraDirs:      []string{mcDir},
		OnlyExtraDirs:  true,
		IncludePhase2:  false,
		IncludePhase3:  false,
		IncludeBrowser: false,
	}
	rep := eng.Run(context.Background(), opts, nil)

	if rep.OverallVerdict != "CHEAT_DETECTED" {
		t.Fatalf("expected CHEAT_DETECTED, got %s (score=%d)", rep.OverallVerdict, rep.OverallScore)
	}
	if rep.Phase1.DisguisedJarsFound < 1 {
		t.Fatalf("expected disguised .png JAR to be detected, got %d", rep.Phase1.DisguisedJarsFound)
	}
	if len(rep.Phase1.ConfigTraces) < 1 {
		t.Fatalf("expected leftover meteor-client config folder trace to be detected")
	}
}
