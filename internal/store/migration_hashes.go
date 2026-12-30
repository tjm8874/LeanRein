package store

// #225 changed only the UPDATE trigger in the #220 pair.
var snapshot225SHA = map[string]string{
	"topic_share_item_bounds_ins": "3c2dcc122c919d073084bd0bcedf87d730d4237111ff9991af5d7221e13ac5c0",
	"topic_share_item_bounds_upd": "21f057507d8ab592da8224e450237371a45a8c526737460b88e876b87d3c78e1",
}

const snapshotUpdate220SHA = "1e7c83390f07161943b9508bd8204fb7ad2bec83e4220e857a4f6d01d599b713"

// Only an intact pair from before #220 may be upgraded.
var previousSnapshotSHA = map[string]string{
	"topic_share_item_bounds_ins": "190348e834deba3f10d5686c7cb02c636339b4bf7d6a9fe4a29d6858d2de0f39",
	"topic_share_item_bounds_upd": "a3eca9e297802441fff082e04950b18e153bb0446d0131405957a66d07253576",
}

// Pin exact sqlite_master.sql bytes by trigger name. Only these previous definitions
// may be replaced. Every migration still verifies the entire kernel before commit.
var legacyTriggerSHA = map[string]string{
	"73a0cf8ec957aae54d5aa59f50dea335aaae0074dbae5487aa97c4264230c07c": "peer_dispatch_egress_guard_ins",                    // v1.1.0
	"bd199194d30d7aaa381d6e6321755a3e06e83e3f459ba2d9ebcdaa457518278f": "peer_dispatch_egress_guard_upd",                    // v1.1.0
	"5e45d632a02f9b84a7c8b9c627bae5d03d94e869126ea29985067ad66a2d4e0f": "external_effects_consume_approval",                 // v1.2.0
	"a8f172876b2a5febe157d1256c3225738ab6cbb03c788f7c418afb7999e72784": "external_effects_consume_approval",                 // v1.3.2
	"6d6cd8d39388a81d861df10c0fc611e9730f45d0ade655a0e1d1f080bd10f050": "external_effects_consume_approval",                 // v1.4.0
	"bd2ec6701f0d59a4d654e825560a36366ac1feeebfb69d8cfd3450d2e16d168b": "peer_dispatch_egress_guard_upd",                    // v1.19.0
	"6d4577106e794b08ef06985dd425dbfa02d82d8686034786a2177d5de2d6c4f9": "approvals_human_role_guard_ins",                    // v1.19.0
	"f0e4f2d876213ffa03d3614f9cbac58cf5c25dff495c9a9b1fac7e813e4ce329": "approvals_human_role_guard_upd",                    // v1.19.0
	"eb518fd58d050ed9284c8cad32a218744a81e74a68ef636b87fccb8a300185bf": "paired_device_guard_ins",                           // v1.19.0
	"23372f546784b2a73272acfbf5ff6b66a410d8a9d3cffac34e6c6bc48d0100dd": "paired_device_guard_upd",                           // v1.19.0
	"608901be5cf87a79fcba97ea642d1d9e703382569385ab70e187146252570ec0": "owner_playbook_guard_ins",                          // v1.19.0
	"442acc09a969068fd07d8ae5acabd5929615e0fef2262c908c1fb5d478498b62": "owner_playbook_guard_upd",                          // v1.19.0
	"bcf581695ad812436ad2b333f756aaff48fe389e88a50c61793d7244cd6c1819": "merge_policy_owner_only_ins",                       // v1.19.0
	"b5a63387884656ba907f9cad653433750d05b47c38a447db0be25e42220edb2b": "merge_policy_owner_only_upd",                       // v1.19.0
	"cbbc92b759c4fe0ea41b1f82897dbbb57463f72a585f0db1c13797be37eaa76c": "owner_change_revokes_merge_policies",               // v1.19.0
	"cafb7b32499afa8cc9dbc6b17cd0f1789f4cf7633ca3284d74d442d39835f84d": "space_member_guard_ins",                            // v1.19.0
	"a20f76e306e588d8902252269c96214120627ff1a6c84949492ea3fcfd406fe0": "space_member_guard_upd",                            // v1.19.0
	"9625f273acd8227bf318f51217974983af172b936632646b342af7f87d6e033e": "revoke_cascades_space_members",                     // v1.19.0
	"bf7793bf1c8d710c22b6371ec7a9542547f030b5602cdd69e09afca8ccd29cba": "external_effects_consume_approval",                 // v1.19.0
	"0abd22659caff7d6b2b333e57beec05dd33d88f4e050043e94f16f635fd18e41": "project_egress_downgrade_evicts_external",          // v1.19.0
	"2cf9b73577f06543ab639a24b621765022d44aabf8968b60ea417cbbc2d880d4": "consent_revocation_cancels_prepared_peer_dispatch", // v1.19.0
}

// #199. All four old definitions must be present together. A current DB with
// two missing guards must not be mistaken for a valid 59-trigger database.
var legacyPublicationSHA = map[string]string{
	"release_ledger_guard_ins":                "6f092d5cdc8f8cb136d65007ad0046b9b34ef9d2161c0debc9beafa06d9993f4",
	"release_ledger_guard_upd":                "8c7bf54b091e714715cd0257b960806338d77064665f4e6b447a96c1d5bb4dec",
	"release_receipt_after_publish_guard":     "857ad4fdcfadfe866ef6bb4222559c9cf1a40f3e2ab49980b802fcaf04ceca0d",
	"release_receipt_after_publish_del_guard": "2b141b606bae86ac6e6d380ca3165ab745d0196d448a181718d544be46940b69",
}

// #216: only the exact previous governance DDL is eligible for replacement.
var previousGovernanceSHA = map[string]string{
	"ai_peer_requires_connector_ins": "1a726babc2537cb5a68db522595b9542c4fc36c70b97a88191ad3824927ef5c8",
	"ai_peer_requires_connector_upd": "5a2d0cd9759a770cbf3d4e17bf000b8b525eae4565106c4533433b3e771b5b55",
	"acp_owner_must_be_human_ins":    "7976148f227940ff73d267c918bad93f2d2f944fdacb28be0bbab39cad0d38f5",
	"acp_owner_must_be_human_upd":    "7c82abdea578090e7ad6cad35cf16f1508be5eb2c70d41f9d267d8af361c8c8f",
	"ai_peer_no_admin_ins":           "08ae15c881c49e1401add4d74709d610c25c4fe7621f7c6afe5e1161b80a079a",
	"ai_peer_no_admin_upd":           "127bf9bdd957640f23abb0a216b718a6682773fa554ab75dae80f13d52edc939",
	"project_last_owner_guard_upd":   "6ad7e61ae95a83cd86ec696cb2d3cd947d59b236f4bf08ffe5edc8645862997f",
	"project_last_owner_guard_del":   "8642650b6db6c656abf1f2e2ef41c0c0e39a5ee641eaa54cc4d8ed8433749f05",
}

var usageBefore236 = map[string]string{
	"usage_ledger_joint_invariant_guard":     "0e87b3f8d9f0e36b9565b1f5e9f7dd80f71e59dbe836ac6c792c2da13cf279c2",
	"usage_ledger_joint_invariant_guard_ins": "693d850b3934a989ff51ce4f161fe88638df088597098edda56d2e4683862887",
}

// Last UPDATE guard before reservation amounts became immutable (#255).
const usageUpdateBefore255 = "1bbdbbe24cc12d97780c6df5509241b424f4f9729f9ac8d32fd0016def7aefbe"
