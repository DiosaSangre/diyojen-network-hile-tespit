package bytecode

import "strings"

// TargetCategory groups sensitive Minecraft classes by functional risk domain.
type TargetCategory string

const (
	CatCoreLoop    TargetCategory = "core_loop"
	CatMovement    TargetCategory = "movement"
	CatCombat      TargetCategory = "combat"
	CatNetwork     TargetCategory = "network"
	CatPacket      TargetCategory = "packet"
	CatHitbox      TargetCategory = "hitbox_entity"
	CatInput       TargetCategory = "input"
	CatRender      TargetCategory = "render"
	CatXRayBlock   TargetCategory = "xray_block"
	CatCrystal     TargetCategory = "end_crystal"
	CatCamera      TargetCategory = "camera"
	CatInventory   TargetCategory = "inventory"
)

// SensitiveTarget maps equivalent class names across Fabric Intermediary, Mojmap (NeoForge/Forge), and Yarn.
type SensitiveTarget struct {
	ID          string
	Category    TargetCategory
	Label       string
	Description string
	Weight      int
	Aliases     []string // internal JVM format using '/'
}

// MinecraftTargets121 holds the unified 1.21.x / 1.21.11 sensitive target table.
var MinecraftTargets121 = []SensitiveTarget{
	{
		ID:          "minecraft_client",
		Category:    CatCoreLoop,
		Label:       "MinecraftClient / Minecraft",
		Description: "Ana oyun döngüsü, saldırı/kullanım tetikleyicileri",
		Weight:      4,
		Aliases: []string{
			"net/minecraft/class_310",
			"net/minecraft/client/Minecraft",
			"net/minecraft/client/MinecraftClient",
		},
	},
	{
		ID:          "local_player",
		Category:    CatMovement,
		Label:       "ClientPlayerEntity / LocalPlayer",
		Description: "Yerel oyuncu hareketi, hız, uçuş, sprint ve yerçekimi kontrolü",
		Weight:      10,
		Aliases: []string{
			"net/minecraft/class_746",
			"net/minecraft/client/player/LocalPlayer",
			"net/minecraft/client/network/ClientPlayerEntity",
		},
	},
	{
		ID:          "interaction_manager",
		Category:    CatCombat,
		Label:       "ClientPlayerInteractionManager / MultiPlayerGameMode",
		Description: "Saldırı (attackEntity), blok kırma/koyma, reach ve combat etkileşimi",
		Weight:      18,
		Aliases: []string{
			"net/minecraft/class_636",
			"net/minecraft/client/multiplayer/MultiPlayerGameMode",
			"net/minecraft/client/network/ClientPlayerInteractionManager",
		},
	},
	{
		ID:          "client_network_handler",
		Category:    CatNetwork,
		Label:       "ClientPlayNetworkHandler / ClientPacketListener",
		Description: "Sunucu-istemci oyun paketi dinleyici ve gönderici",
		Weight:      12,
		Aliases: []string{
			"net/minecraft/class_634",
			"net/minecraft/client/multiplayer/ClientPacketListener",
			"net/minecraft/client/network/ClientPlayNetworkHandler",
		},
	},
	{
		ID:          "client_connection",
		Category:    CatNetwork,
		Label:       "ClientConnection / Connection",
		Description: "Netty ağ bağlantısı, paket engelleme/geciktirme (Blink/FakeLag/Velocity)",
		Weight:      16,
		Aliases: []string{
			"net/minecraft/class_2535",
			"net/minecraft/network/Connection",
			"net/minecraft/network/ClientConnection",
		},
	},
	{
		ID:          "packet_move",
		Category:    CatPacket,
		Label:       "PlayerMoveC2SPacket / ServerboundMovePlayerPacket",
		Description: "Konum ve bakış açısı paketi manipülasyonu (SilentAim/NoFall/Fly)",
		Weight:      20,
		Aliases: []string{
			"net/minecraft/class_2828",
			"net/minecraft/network/protocol/game/ServerboundMovePlayerPacket",
			"net/minecraft/network/packet/c2s/play/PlayerMoveC2SPacket",
		},
	},
	{
		ID:          "packet_interact_entity",
		Category:    CatPacket,
		Label:       "PlayerInteractEntityC2SPacket / ServerboundInteractPacket",
		Description: "Doğrudan varlık saldırı/etkileşim paketi üretimi (KillAura/Criticals)",
		Weight:      22,
		Aliases: []string{
			"net/minecraft/class_2824",
			"net/minecraft/network/protocol/game/ServerboundInteractPacket",
			"net/minecraft/network/packet/c2s/play/PlayerInteractEntityC2SPacket",
		},
	},
	{
		ID:          "packet_swing",
		Category:    CatPacket,
		Label:       "HandSwingC2SPacket / ServerboundSwingPacket",
		Description: "El sallama / vuruş paketi manipülasyonu",
		Weight:      10,
		Aliases: []string{
			"net/minecraft/class_2879",
			"net/minecraft/network/protocol/game/ServerboundSwingPacket",
			"net/minecraft/network/packet/c2s/play/HandSwingC2SPacket",
		},
	},
	{
		ID:          "entity_base",
		Category:    CatHitbox,
		Label:       "Entity",
		Description: "Varlık hitbox, hedefleme payı (getTargetingMargin) ve ESP verileri",
		Weight:      10,
		Aliases: []string{
			"net/minecraft/class_1297",
			"net/minecraft/world/entity/Entity",
			"net/minecraft/entity/Entity",
		},
	},
	{
		ID:          "living_entity",
		Category:    CatHitbox,
		Label:       "LivingEntity",
		Description: "Canlı varlık can/efekt/hareket/knockback manipülasyonu",
		Weight:      8,
		Aliases: []string{
			"net/minecraft/class_1309",
			"net/minecraft/world/entity/LivingEntity",
			"net/minecraft/entity/LivingEntity",
		},
	},
	{
		ID:          "mouse_input",
		Category:    CatInput,
		Label:       "Mouse / MouseHandler",
		Description: "Fare tıklama/hareket kancası (AutoClicker, AimAssist, TriggerBot)",
		Weight:      14,
		Aliases: []string{
			"net/minecraft/class_312",
			"net/minecraft/client/MouseHandler",
			"net/minecraft/client/Mouse",
		},
	},
	{
		ID:          "keyboard_input",
		Category:    CatInput,
		Label:       "Keyboard / KeyboardHandler",
		Description: "Klavye girdi kancası (Macro, RightShift ClickGUI)",
		Weight:      6,
		Aliases: []string{
			"net/minecraft/class_309",
			"net/minecraft/client/KeyboardHandler",
			"net/minecraft/client/Keyboard",
		},
	},
	{
		ID:          "game_renderer",
		Category:    CatRender,
		Label:       "GameRenderer",
		Description: "Kamera, ışın izleme (updateTargetedEntity / Reach) ve render kancası",
		Weight:      12,
		Aliases: []string{
			"net/minecraft/class_757",
			"net/minecraft/client/renderer/GameRenderer",
			"net/minecraft/client/render/GameRenderer",
		},
	},
	{
		ID:          "world_renderer",
		Category:    CatRender,
		Label:       "WorldRenderer / LevelRenderer",
		Description: "Dünya/varlık/sandık ESP, Tracer ve duvar arkası çizim kancası",
		Weight:      8,
		Aliases: []string{
			"net/minecraft/class_761",
			"net/minecraft/client/renderer/LevelRenderer",
			"net/minecraft/client/render/WorldRenderer",
		},
	},
	{
		ID:          "block_xray",
		Category:    CatXRayBlock,
		Label:       "Block / AbstractBlock",
		Description: "Blok yüzey görünürlüğü (shouldDrawSide) — XRay hedefi",
		Weight:      14,
		Aliases: []string{
			"net/minecraft/class_2248",
			"net/minecraft/world/level/block/Block",
			"net/minecraft/block/Block",
		},
	},
	{
		ID:          "end_crystal",
		Category:    CatCrystal,
		Label:       "EndCrystalEntity / EndCrystal",
		Description: "End Crystal etkileşimi (Crystal Optimizer / AutoCrystal)",
		Weight:      18,
		Aliases: []string{
			"net/minecraft/class_1511",
			"net/minecraft/world/entity/boss/enderdragon/EndCrystal",
			"net/minecraft/entity/decoration/EndCrystalEntity",
		},
	},
	{
		ID:          "camera",
		Category:    CatCamera,
		Label:       "Camera",
		Description: "Kamera pozisyon/rotasyon ayırma (Freecam)",
		Weight:      12,
		Aliases: []string{
			"net/minecraft/class_4184",
			"net/minecraft/client/Camera",
			"net/minecraft/client/render/Camera",
		},
	},
	{
		ID:          "player_inventory",
		Category:    CatInventory,
		Label:       "PlayerInventory / Inventory",
		Description: "Envanter/hotbar otomatik slot değişimi (AutoTotem, MaceSwap, AnchorMacro)",
		Weight:      12,
		Aliases: []string{
			"net/minecraft/class_1661",
			"net/minecraft/world/entity/player/Inventory",
			"net/minecraft/entity/player/PlayerInventory",
		},
	},
}

// SensitiveMethodToken represents high-risk Minecraft method names (Mojmap, Yarn, and Fabric Intermediary).
type SensitiveMethodToken struct {
	Token       string
	Label       string
	Category    string
	Weight      int
	Description string
}

// SensitiveMethods121 lists specific methods strongly correlated with combat/hitbox/xray cheats.
var SensitiveMethods121 = []SensitiveMethodToken{
	{Token: "getTargetingMargin", Label: "Entity.getTargetingMargin", Category: "hitbox", Weight: 28, Description: "Hitbox genişletme (Hitbox Expander) hedef metodu"},
	{Token: "getPickRadius", Label: "Entity.getPickRadius", Category: "hitbox", Weight: 28, Description: "Hitbox seçme yarıçapı (Hitbox Expander Mojmap) hedef metodu"},
	{Token: "method_5871", Label: "Entity.getTargetingMargin (Intermediary)", Category: "hitbox", Weight: 28, Description: "Fabric Intermediary hitbox genişletme hedef metodu"},
	{Token: "shouldDrawSide", Label: "Block.shouldDrawSide", Category: "xray", Weight: 24, Description: "XRay blok yüzeyi gizleme hedef metodu"},
	{Token: "shouldRenderFace", Label: "Block.shouldRenderFace (Mojmap)", Category: "xray", Weight: 24, Description: "XRay blok yüzeyi gizleme (Mojmap) hedef metodu"},
	{Token: "method_9607", Label: "Block.shouldDrawSide (Intermediary)", Category: "xray", Weight: 24, Description: "Fabric Intermediary XRay blok görünürlük metodu"},
	{Token: "attackEntity", Label: "attackEntity", Category: "combat", Weight: 16, Description: "Doğrudan varlık saldırı çağrısı (KillAura/TriggerBot)"},
	{Token: "method_2918", Label: "attackEntity (Intermediary)", Category: "combat", Weight: 16, Description: "Fabric Intermediary varlık saldırı çağrısı"},
	{Token: "updateTargetedEntity", Label: "GameRenderer.updateTargetedEntity (Reach)", Category: "reach", Weight: 20, Description: "Vuruş menzili / ışın izleme (Reach/AimAssist) hedefi"},
	{Token: "method_3190", Label: "GameRenderer.updateTargetedEntity (Intermediary)", Category: "reach", Weight: 20, Description: "Fabric Intermediary vuruş menzili (Reach) hedefi"},
	{Token: "pick", Label: "GameRenderer.pick", Category: "reach", Weight: 10, Description: "Mojmap hedef ışın izleme (Reach) metodu"},
	{Token: "getEntityInteractionRange", Label: "Player.getEntityInteractionRange", Category: "reach", Weight: 26, Description: "1.21+ varlık vuruş mesafesi (Reach) özelliği manipülasyonu"},
	{Token: "entityInteractionRange", Label: "Player.entityInteractionRange (Mojmap)", Category: "reach", Weight: 26, Description: "1.21+ Mojmap varlık vuruş mesafesi manipülasyonu"},
	{Token: "method_55754", Label: "PlayerEntity.getEntityInteractionRange (Intermediary)", Category: "reach", Weight: 26, Description: "1.21+ Fabric Intermediary varlık vuruş mesafesi (Reach)"},
	{Token: "getBlockInteractionRange", Label: "Player.getBlockInteractionRange", Category: "reach", Weight: 20, Description: "1.21+ blok erişim mesafesi (Block Reach) manipülasyonu"},
	{Token: "method_55755", Label: "PlayerEntity.getBlockInteractionRange (Intermediary)", Category: "reach", Weight: 20, Description: "1.21+ Fabric Intermediary blok erişim mesafesi"},
	{Token: "clickSlot", Label: "InteractionManager.clickSlot (AutoTotem)", Category: "inventory", Weight: 14, Description: "Otomatik envanter slot tıklama (AutoTotem/AutoArmor)"},
	{Token: "method_2906", Label: "InteractionManager.clickSlot (Intermediary)", Category: "inventory", Weight: 14, Description: "Fabric Intermediary otomatik envanter slot tıklama"},
	{Token: "handleInventoryMouseClick", Label: "MultiPlayerGameMode.handleInventoryMouseClick", Category: "inventory", Weight: 14, Description: "Mojmap otomatik envanter tıklama (AutoTotem)"},
}

// DangerousAPI represents Java/Native APIs commonly abused by ghost clients, injectors, or autoclickers.
type DangerousAPI struct {
	ID          string
	ClassPrefix string
	MethodHint  string // optional; if empty, class match alone triggers
	Weight      int
	Severity    string
	Description string
}

// DangerousJavaAPIs lists runtime APIs rarely needed by normal Minecraft mods.
var DangerousJavaAPIs = []DangerousAPI{
	{
		ID:          "awt_robot",
		ClassPrefix: "java/awt/Robot",
		Weight:      35,
		Severity:    "high",
		Description: "java.awt.Robot kullanımı — donanım seviyesi sahte fare/klavye tıklaması (AutoClicker/Macro)",
	},
	{
		ID:          "instrumentation",
		ClassPrefix: "java/lang/instrument/Instrumentation",
		Weight:      45,
		Severity:    "critical",
		Description: "JVM Instrumentation API — çalışma zamanında bytecode enjeksiyonu (JavaAgent/Injector)",
	},
	{
		ID:          "native_load",
		ClassPrefix: "java/lang/System",
		MethodHint:  "loadLibrary",
		Weight:      22,
		Severity:    "medium",
		Description: "Native DLL/SO kütüphane yükleme (System.loadLibrary) — harici native hile/JNI enjeksiyon riski",
	},
	{
		ID:          "native_load_path",
		ClassPrefix: "java/lang/System",
		MethodHint:  "load",
		Weight:      28,
		Severity:    "high",
		Description: "Doğrudan dosya yolundan native DLL yükleme (System.load) — geçici dizinden native ghost client yükleyici riski",
	},
	{
		ID:          "define_class",
		ClassPrefix: "java/lang/ClassLoader",
		MethodHint:  "defineClass",
		Weight:      30,
		Severity:    "high",
		Description: "Bellekten dinamik sınıf yükleme (ClassLoader.defineClass) — şifreli payload/loader tekniği",
	},
	{
		ID:          "url_classloader",
		ClassPrefix: "java/net/URLClassLoader",
		Weight:      20,
		Severity:    "medium",
		Description: "Dinamik URLClassLoader — dış kaynaklı veya gizli JAR yükleme kabiliyeti",
	},
	{
		ID:          "sun_unsafe",
		ClassPrefix: "sun/misc/Unsafe",
		Weight:      18,
		Severity:    "medium",
		Description: "sun.misc.Unsafe kullanımı — düşük seviye bellek veya sınıf manipülasyonu",
	},
	{
		ID:          "process_exec",
		ClassPrefix: "java/lang/Runtime",
		MethodHint:  "exec",
		Weight:      26,
		Severity:    "high",
		Description: "Runtime.exec ile harici sistem komutu çalıştırma (Self-Destruct veya harici araç tetikleme riski)",
	},
	{
		ID:          "jna_native",
		ClassPrefix: "com/sun/jna/",
		Weight:      26,
		Severity:    "high",
		Description: "JNA (Java Native Access) — Windows Win32 API (SendInput / GetAsyncKeyState) çağrısı riski",
	},
}

var aliasLookup map[string]*SensitiveTarget

func init() {
	aliasLookup = make(map[string]*SensitiveTarget, 64)
	for i := range MinecraftTargets121 {
		t := &MinecraftTargets121[i]
		for _, a := range t.Aliases {
			aliasLookup[a] = t
			aliasLookup[strings.ReplaceAll(a, "/", ".")] = t
		}
	}
}

// LookupTarget resolves an internal JVM class name or dotted class name to a SensitiveTarget.
func LookupTarget(className string) *SensitiveTarget {
	clean := strings.TrimPrefix(className, "L")
	clean = strings.TrimSuffix(clean, ";")
	// Strip inner class suffix when matching outer packet/entity targets (e.g. class_2828$class_2830 -> class_2828)
	if t, ok := aliasLookup[clean]; ok {
		return t
	}
	if idx := strings.IndexByte(clean, '$'); idx > 0 {
		if t, ok := aliasLookup[clean[:idx]]; ok {
			return t
		}
	}
	return nil
}
