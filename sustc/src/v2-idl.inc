  "instructions": [
    {"name":"init_vault","discriminator":[32],"accounts":[
      {"name":"payer","signer":true,"writable":true},{"name":"vault","writable":true},
      {"name":"system_program","address":"11111111111111111111111111111111"}
    ],"args":[
      {"name":"pq_pk","type":{"array":["u8",32]}},{"name":"policy","type":"u8","docs":["Bit 0: hybrid, 1: operator 128f, 2: recovery 128f. Other bits must be zero."]},
      {"name":"ed25519_pk","type":"pubkey"},{"name":"operator","type":"pubkey"},
      {"name":"recovery","type":"pubkey"},{"name":"recovery_pq","type":{"array":["u8",32]}},
      {"name":"delay_slots","type":"u64"}
    ]},
    {"name":"open_session","discriminator":[33],"accounts":[
      {"name":"authority","signer":true,"writable":true},{"name":"session","writable":true},
      {"name":"vault"},{"name":"system_program","address":"11111111111111111111111111111111"}
    ],"args":[{"name":"purpose","type":"u8"},{"name":"expires_at_slot","type":"u64"},{"name":"call_hash","type":{"array":["u8",32]}}]},
    {"name":"write","discriminator":[34],"docs":["Append raw signature bytes after offset; no length prefix."],
      "accounts":[{"name":"authority","signer":true},{"name":"session","writable":true}],"args":[{"name":"offset","type":"u16"}]},
    {"name":"verify","discriminator":[35],"accounts":[{"name":"authority","signer":true},{"name":"session","writable":true},{"name":"vault"}],
      "args":[{"name":"max_stages","type":"u8"}]},
    {"name":"execute","discriminator":[36],"docs":["Append constrained accounts and any additional Ed25519 signer."],"accounts":[
      {"name":"authority","signer":true,"writable":true},{"name":"session","writable":true},{"name":"vault","writable":true},
      {"name":"treasury","writable":true},{"name":"system_program","address":"11111111111111111111111111111111"}
    ],"args":[{"name":"action","type":{"defined":{"name":"Action"}}}]},
    {"name":"close_session","discriminator":[37],"accounts":[{"name":"authority","signer":true,"writable":true},{"name":"session","writable":true}],"args":[]},
    {"name":"cleanup","discriminator":[38],"accounts":[{"name":"refund_authority","writable":true},{"name":"session","writable":true}],"args":[]},
    {"name":"finalize","discriminator":[39],"accounts":[{"name":"vault","writable":true}],"args":[]}
  ],
  "accounts":[{"name":"Vault","discriminator":[3]},{"name":"Session","discriminator":[4]},{"name":"FastSession","discriminator":[5]}],
  "types":[
    {"name":"Action","type":{"kind":"enum","variants":[
      {"name":"call","fields":[{"defined":{"name":"GuardedCall"}}]},
      {"name":"rotate","fields":[{"defined":{"name":"NextKeys"}}]},
      {"name":"cancel"},
      {"name":"propose","fields":[{"defined":{"name":"NextKeys"}}]},
      {"name":"migrate","fields":[{"name":"next_suite","type":"u8"},{"name":"keys","type":{"defined":{"name":"NextKeys"}}}]}
    ]}},
    {"name":"NextKeys","type":{"kind":"struct","fields":[
      {"name":"pq_pk","type":{"array":["u8",32]}},{"name":"operator","type":"pubkey"},{"name":"ed25519_pk","type":"pubkey"}
    ]}},
    {"name":"Vault","type":{"kind":"struct","fields":[
      {"name":"bump","type":"u8"},{"name":"treasury_bump","type":"u8"},{"name":"policy","type":"u8"},
      {"name":"pq_pk","type":{"array":["u8",32]}},{"name":"ed25519_pk","type":"pubkey"},{"name":"nonce","type":"u64"},
      {"name":"state","type":{"defined":{"name":"VaultState"}}},{"name":"genesis","type":{"array":["u8",32]}},
      {"name":"key_version","type":"u64"},{"name":"operator","type":"pubkey"},{"name":"recovery","type":"pubkey"},
      {"name":"delay_slots","type":"u64"},{"name":"pending_slot","type":"u64"},{"name":"next_keys","type":{"defined":{"name":"NextKeys"}}},
      {"name":"recovery_pq","type":{"array":["u8",32]}}
    ]}},
    {"name":"FastSession","docs":["Read the same prefix as Session. Once grown, another 9232 signature bytes follow the prefix without a length field."],
      "type":{"kind":"struct","fields":[{"name":"prefix","type":{"defined":{"name":"Session"}}}]}},
    {"name":"Session","type":{"kind":"struct","fields":[
      {"name":"status","type":"u8"},{"name":"bump","type":"u8"},{"name":"stage","type":"u8"},
      {"name":"authority","type":"pubkey"},{"name":"vault","type":"pubkey"},{"name":"nonce","type":"u64"},
      {"name":"call_hash","type":{"array":["u8",32]}},{"name":"message","type":{"array":["u8",32]}},
      {"name":"written","type":"u16"},{"name":"node","type":{"array":["u8",16]}},{"name":"idx_tree","type":"u64"},
      {"name":"idx_leaf","type":"u16"},{"name":"expires_at_slot","type":"u64"},{"name":"key_version","type":"u64"},
      {"name":"purpose","type":"u8"},{"name":"signature","type":{"array":["u8",7856]}}
    ]}},
