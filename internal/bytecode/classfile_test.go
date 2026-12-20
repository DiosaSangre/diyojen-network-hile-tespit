package bytecode_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jarsentinel/jarsentinel/internal/bytecode"
)

// TestRealJavac21ClassFileParsing compiles a real Java 21 class with OpenJDK javac
// (when available) containing a <clinit> XOR decryption loop and verifies ParseClass.
func TestRealJavac21ClassFileParsing(t *testing.T) {
	javacPath, err := exec.LookPath("javac")
	if err != nil {
		t.Skip("javac not installed; skipping real JVM bytecode test")
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "a")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	javaSrc := `package a;
public class b {
    public static final String DECODED;
    static {
        byte[] enc = new byte[]{12, 44, 99, 10, 55, 77};
        char[] out = new char[enc.length];
        for (int i = 0; i < enc.length; i++) {
            int x = enc[i] ^ 0x5A;
            int y = x ^ (i * 7);
            int z = y ^ 0x1F;
            out[i] = (char) z;
            enc[i] = (byte) z;
        }
        DECODED = new String(out);
    }
    public void run() {
        String s = "net/minecraft/class_636";
        if (s.length() > 0) {
            System.out.println(DECODED);
        }
    }
}
`
	srcFile := filepath.Join(srcDir, "b.java")
	if err := os.WriteFile(srcFile, []byte(javaSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(javacPath, "-d", tmp, srcFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("javac failed: %v\n%s", err, string(out))
	}

	classBytes, err := os.ReadFile(filepath.Join(tmp, "a", "b.class"))
	if err != nil {
		t.Fatal(err)
	}

	ci, err := bytecode.ParseClass(classBytes)
	if err != nil {
		t.Fatalf("ParseClass failed on real javac Java 21 bytecode: %v", err)
	}

	if ci.ThisClass != "a/b" {
		t.Fatalf("expected ThisClass=a/b, got %s", ci.ThisClass)
	}
	if !ci.IsObfuscatedName {
		t.Fatalf("expected a/b to be flagged as obfuscated class name")
	}
	if !ci.HasClinitDecryptor {
		t.Fatalf("expected <clinit> XOR + array store pattern to be detected in real javac bytecode")
	}
}
