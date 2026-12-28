rule generic_pyarmor {
  meta:
    category = "evasion"
    reason = "Code locked with PyArmor"
    level = "hint"
    scope = "source"
  strings:
    $a = "from pyarmor_runtime"
    $b = "__pyarmor__("
    $c = "from pytransform import"
  condition:
    filesize < 60MB and any of them
}

rule generic_js_obfuscator {
  meta:
    category = "evasion"
    reason = "Obfuscated JavaScript"
    level = "hint"
    scope = "source"
  strings:
    $a = "_0x"
    $b = "while(!![])"
  condition:
    filesize < 60MB and #a > 200 and $b
}
