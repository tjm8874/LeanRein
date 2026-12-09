package capability

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ResolveSecret resolves a credential reference directly into process memory
// without ever printing or including secret values in error messages.
//
// Supported schemes:
//   - "" | "none" | "local:*" | "http://*" -> "" (no bearer token needed)
//   - "keychain:<service>/<account>"       -> macOS Keychain (fallback to chmod-600 credentials.env / ~/.env)
//   - "env:<ENV_VAR_NAME>"                 -> process env or credentials.env
func ResolveSecret(credRef string) (string, error) {
	ref := strings.TrimSpace(credRef)
	if ref == "" || ref == "none" || strings.HasPrefix(ref, "local:") || strings.HasPrefix(ref, "http://") {
		return "", nil
	}

	if strings.HasPrefix(ref, "keychain:") {
		spec := strings.TrimPrefix(ref, "keychain:")
		parts := strings.SplitN(spec, "/", 2)
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", errors.New("malformed keychain credential_ref (expected keychain:<service>/<account>)")
		}
		service, account := parts[0], parts[1]
		if runtime.GOOS == "darwin" {
			out, err := exec.Command("security", "find-generic-password", "-s", service, "-a", account, "-w").Output()
			if err == nil {
				if val := strings.TrimSpace(string(out)); val != "" {
					return val, nil
				}
			}
		}
		envName := accountToEnvVar(account)
		if val := readFromProtectedEnvFiles(envName); val != "" {
			return val, nil
		}
		return "", fmt.Errorf("credential %q not found in OS Keychain or protected credentials.env", account)
	}

	if strings.HasPrefix(ref, "env:") {
		envName := strings.TrimPrefix(ref, "env:")
		if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
			return v, nil
		}
		if v := readFromProtectedEnvFiles(envName); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("credential env var %q is not configured", envName)
	}

	return "", fmt.Errorf("unsupported credential_ref scheme")
}

func accountToEnvVar(account string) string {
	switch account {
	case "openrouter_api_key":
		return "OPENROUTER_API_KEY"
	case "openai_api_key":
		return "OPENAI_API_KEY"
	case "anthropic_api_key":
		return "ANTHROPIC_API_KEY"
	case "gemini_api_key":
		return "GEMINI_API_KEY"
	case "xai_api_key":
		return "XAI_API_KEY"
	default:
		return strings.ToUpper(account)
	}
}

func readFromProtectedEnvFiles(envName string) string {
	home, err := os.UserHomeDir()
	if err != nil || envName == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(home, ".local", "share", "leanrein", "credentials.env"),
		filepath.Join(home, ".env"),
	}
	prefix := envName + "="
	for _, p := range candidates {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, prefix) {
				val := strings.Trim(strings.TrimPrefix(line, prefix), `"'`)
				_ = f.Close()
				return val
			}
		}
		_ = f.Close()
	}
	return ""
}
