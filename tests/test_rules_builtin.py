"""Every built-in rule: one line it must match and one it must not."""

from pathlib import Path

import pytest

from pq_readiness.rules import load_rules

RULES = {r.id: r for r in load_rules()}

CASES: list[tuple[str, str, str, str]] = [
    (
        "rsa-keygen",
        "keys.php",
        '$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA, "private_key_bits" => 2048]);',
        '$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC]);',
    ),
    (
        "rsa-keygen",
        "options.php",
        r'"private_key_type" => \OPENSSL_KEYTYPE_RSA,',
        "$option = OPENSSL_KEYTYPE_RSA_CUSTOM;",
    ),
    (
        "ecdsa-keygen",
        "keys.php",
        '$ec = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);',
        '$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_X25519]);',
    ),
    (
        "ecdsa-keygen",
        "options.php",
        r'"private_key_type" => \OPENSSL_KEYTYPE_EC,',
        "$option = OPENSSL_KEYTYPE_EC_CUSTOM;",
    ),
    # (rule id, file name, matching line, non-matching line)
    ("jwt-rsa", "auth.py", 'jwt.encode(p, key, algorithm="RS256")', 'algorithm="HS256"'),
    ("rsa-keygen", "keys.py", "rsa.generate_private_key(public_exponent=65537, key_size=2048)", "aes.encrypt(x)"),
    ("rsa-keygen", "Keys.java", 'KeyPairGenerator.getInstance("RSA")', 'KeyPairGenerator.getInstance("ML-DSA")'),
    ("ecdsa-keygen", "sign.ts", "generateKeyPairSync('ec', { namedCurve: 'P-256' })", "generateKeyPairSync('ed448')"),
    ("ecdh-dh-key-exchange", "kex.js", "const ecdh = crypto.createECDH('prime256v1')", "crypto.createHash('sha256')"),
    ("ecdh-dh-key-exchange", "Kex.cs", "using var ecdh = ECDiffieHellman.Create();", "MLKem.GenerateKey()"),
    (
        "tls-classical-groups",
        "nginx.conf",
        "ssl_ecdh_curve X25519:prime256v1;",
        "ssl_ecdh_curve X25519MLKEM768:X25519;",
    ),
    ("tls-legacy-protocol", "nginx.conf", "ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1.3;"),
    ("ssh-classical-key", "deploy_key.pub", "ssh-ed25519 AAAAC3Nza user@host", "# ssh-ed25519 notes"),
    ("ssh-classical-key", "id_rsa", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PUBLIC KEY-----"),
    ("jwt-ecdsa", "auth.ts", "sign(p, key, { algorithm: 'ES256' })", "algorithm: 'EDDSA'"),
    (
        "token-long-lifetime",
        "auth.js",
        "jwt.sign(p, key, { expiresIn: '30d' })",
        "jwt.sign(p, key, { expiresIn: '15m' })",
    ),
    ("token-long-lifetime", "auth.ts", 'const opts = { expiresIn: "48h" }', 'const opts = { expiresIn: "1d" }'),
    ("token-long-lifetime", "auth.js", "sign(p, k, { expiresIn: 2592000 })", "sign(p, k, { expiresIn: 3600 })"),
    (
        "token-long-lifetime",
        "auth.py",
        '"exp": datetime.now(UTC) + timedelta(days=30),',
        '"exp": datetime.now(UTC) + timedelta(minutes=15),',
    ),
    (
        "token-long-lifetime",
        "auth.py",
        "ACCESS_TOKEN_EXPIRES = timedelta(hours=48)",
        "cache_expiry = timedelta(hours=2)",
    ),
    (
        "token-long-lifetime",
        "Tokens.java",
        ".setExpiration(Date.from(now.plus(Duration.ofDays(30))))  // token",
        ".setExpiration(Date.from(now.plus(Duration.ofMinutes(15))))  // token",
    ),
    (
        "token-long-lifetime",
        "Tokens.cs",
        "Expires = DateTime.UtcNow.AddDays(30),",
        "Expires = DateTime.UtcNow.AddMinutes(15),",
    ),
    (
        "token-long-lifetime",
        "auth.go",
        '"exp": time.Now().Add(time.Hour * 24 * 30).Unix(),',
        '"exp": time.Now().Add(time.Minute * 15).Unix(),',
    ),
    (
        "token-long-lifetime",
        "auth.go",
        "ExpiresAt: jwt.NewNumericDate(time.Now().AddDate(0, 1, 0)),",
        "AddDate(0, 0, 1)",
    ),
    ("token-long-lifetime", ".env", "JWT_EXPIRES_IN=30d", "JWT_EXPIRES_IN=15m"),
    ("token-long-lifetime", "config.yaml", "access_token_ttl: 7d", "cache_ttl: 7d"),
    (
        "token-no-expiry",
        "auth.js",
        "const t = jwt.sign({ sub: user.id }, process.env.SECRET)",
        "jwt.sign({ sub: id }, s, opts)",
    ),
    (
        "ssh-kex-classical",
        "sshd_config",
        "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
    ),
    (
        "ssh-kex-classical",
        "sshd_config",
        "KexAlgorithms -mlkem768x25519-sha256",
        "KexAlgorithms +diffie-hellman-group14-sha256",
    ),
    (
        "ssh-host-key-settings",
        "sshd_config",
        "HostKey /etc/ssh/ssh_host_ed25519_key",
        "# HostKey /etc/ssh/ssh_host_rsa_key",
    ),
    (
        "ssh-host-key-settings",
        "sshd_config",
        "PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512",
        "PasswordAuthentication no",
    ),
    (
        "ssh-keygen-classical",
        "setup.sh",
        'ssh-keygen -t ed25519 -f deploy_key -N ""',
        "ssh-keygen -l -f deploy_key.pub",
    ),
    ("git-commit-signing", ".gitconfig", "    gpgsign = true", "    autocrlf = input"),
    (
        "git-commit-signing",
        "setup.sh",
        "git config --global user.signingkey ~/.ssh/id_ed25519.pub",
        "git config --global user.name me",
    ),
    ("git-commit-signing", ".gitconfig", "    format = ssh", "    format = short"),
    ("cosign-key", "release.yml", "run: cosign sign --key cosign.key $IMAGE", "run: cosign sign $IMAGE"),
    ("cosign-key", "Makefile", "\tcosign generate-key-pair", "\tcosign verify $(IMAGE)"),
    ("code-signing-tool", "build.ps1", "signtool sign /fd SHA256 /a app.exe", "signtool verify /pa app.exe"),
    (
        "code-signing-tool",
        "pom.xml",
        "<artifactId>maven-jarsigner-plugin</artifactId>",
        "<artifactId>maven-jar-plugin</artifactId>",
    ),
    ("code-signing-tool", "release.sh", "apksigner sign --ks release.jks app.apk", "apksigner verify app.apk"),
    ("code-signing-tool", "app.gradle", "    signingConfigs {", "    buildTypes {"),
    (
        "tls-hybrid-not-first",
        "nginx.conf",
        "ssl_ecdh_curve X25519:X25519MLKEM768;",
        "ssl_ecdh_curve X25519MLKEM768:X25519;",
    ),
    ("tls-hybrid-not-first", "openssl.cnf", "Groups = x25519:X25519MLKEM768", "Groups = X25519MLKEM768:x25519"),
    ("tls-hybrid-not-first", "server.js", "ecdhCurve: 'X25519:X25519MLKEM768',", "ecdhCurve: 'X25519MLKEM768:X25519',"),
    (
        "tls-hybrid-not-first",
        "server.go",
        "CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768},",
        "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},",
    ),
    ("tls-pq-no-fallback", "nginx.conf", "ssl_ecdh_curve X25519MLKEM768;", "ssl_ecdh_curve X25519MLKEM768:X25519;"),
    (
        "tls-pq-no-fallback",
        "openssl.cnf",
        "Groups = X25519MLKEM768:SecP256r1MLKEM768",
        "Groups = X25519MLKEM768:x25519",
    ),
    ("tls-pq-no-fallback", "server.ts", 'ecdhCurve: "X25519MLKEM768",', 'ecdhCurve: "X25519MLKEM768:X25519",'),
    (
        "tls-pq-no-fallback",
        "server.go",
        "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},",
        "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},",
    ),
    (
        "ssh-kex-hybrid-not-first",
        "sshd_config",
        "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
    ),
    (
        "ssh-kex-no-fallback",
        "sshd_config",
        "KexAlgorithms mlkem768x25519-sha256",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
    ),
    ("token-no-expiry", "auth.js", "jwt.sign({ sub: id }, secret);", "jwt.sign({ sub: id, exp: soon }, secret)"),
    (
        "token-no-expiry",
        "auth.py",
        'jwt.encode({"sub": "1"}, key, algorithm="RS256")',
        'jwt.encode({"sub": "1", "exp": exp}, k)',
    ),
]


@pytest.mark.parametrize(("rule_id", "file", "hit", "miss"), CASES)
def test_rule(rule_id: str, file: str, hit: str, miss: str) -> None:
    rule = RULES[rule_id]
    assert rule.applies_to(Path(file))
    assert any(p.search(hit) for p in rule.patterns), hit
    assert not any(p.search(miss) for p in rule.patterns), miss


def test_every_rule_has_a_case() -> None:
    assert {c[0] for c in CASES} == set(RULES)


def test_sample_app_has_exactly_the_expected_findings() -> None:
    from pq_readiness.scanner import scan

    found = {(f.path, f.line, f.rule.id) for f in scan(Path(__file__).parent / "fixtures" / "sample-app", load_rules())}
    assert found == {
        ("auth.py", 4, "rsa-keygen"),
        ("auth.py", 5, "jwt-rsa"),
        ("auth.py", 5, "token-no-expiry"),
        ("nginx.conf", 2, "tls-legacy-protocol"),
        ("nginx.conf", 3, "tls-classical-groups"),
    }


@pytest.mark.parametrize(
    "line",
    [
        "ssl_ecdh_curve X25519MLKEM768:X25519;",
        "ssl_ecdh_curve X25519:prime256v1;",
        "ssl_ecdh_curve X25519:X25519MLKEM768;",
        "ssl_ecdh_curve X25519MLKEM768;",
    ],
)
def test_each_group_list_gets_at_most_one_key_exchange_rule(line: str) -> None:
    """A list is either fine, classical-only, hybrid-not-first or without fallback: never two of them."""
    ids = {"tls-classical-groups", "tls-hybrid-not-first", "tls-pq-no-fallback"}
    hits = [i for i in ids if any(p.search(line) for p in RULES[i].patterns)]
    assert len(hits) <= 1, hits
