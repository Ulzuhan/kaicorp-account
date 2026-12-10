package config

import "testing"

func TestConfiguracionSMTPRequiredYGoTrueCAFile(t *testing.T) {
	configuracionMinima(t)
	t.Setenv("ACCOUNT_SMTP_REQUIRED", "1")
	if _, err := FromEnv(); err == nil {
		t.Fatal("ACCOUNT_SMTP_REQUIRED=1 sin SMTP debía impedir el arranque")
	}

	configuracionMinima(t)
	t.Setenv("ACCOUNT_SMTP_REQUIRED", "maybe")
	if _, err := FromEnv(); err == nil {
		t.Fatal("valor inválido en ACCOUNT_SMTP_REQUIRED debía fallar")
	}

	configuracionMinima(t)
	t.Setenv("ACCOUNT_SMTP_REQUIRED", "1")
	t.Setenv("ACCOUNT_SMTP_HOST", "smtp.example.com")
	t.Setenv("ACCOUNT_SMTP_USER", "resend")
	t.Setenv("ACCOUNT_SMTP_PASS", "re_test")
	t.Setenv("ACCOUNT_SMTP_FROM", "KaiCorp Labs <no-reply@example.com>")
	t.Setenv("ACCOUNT_GOTRUE_CA_FILE", " /run/ca.pem ")
	cfg, err := FromEnv()
	if err != nil {
		t.Fatalf("configuración válida con SMTP obligatorio: %v", err)
	}
	if !cfg.SMTPRequired {
		t.Fatal("SMTPRequired debía ser true")
	}
	if cfg.GoTrueCAFile != "/run/ca.pem" {
		t.Fatalf("GoTrueCAFile=%q, quería /run/ca.pem", cfg.GoTrueCAFile)
	}
}
