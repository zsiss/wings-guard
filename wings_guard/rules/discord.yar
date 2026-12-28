rule discord_selfbot_client_properties
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: logs in as the Discord app of a user (client properties)"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/aiko-chan-ai/discord.js-selfbot-v13 https://github.com/dolfies/discord.py-self"
    strings:
        $build = "client_build_number"
        $p1 = "release_channel" fullword
        $p2 = "browser_user_agent" fullword
        $p3 = "browser_version" fullword
        $p4 = "client_event_source" fullword
        $p5 = "native_build_number" fullword
        $p6 = "has_client_mods" fullword
        $p7 = "client_launch_id" fullword
        $p8 = "client_heartbeat_session_id" fullword
        $p9 = "x-super-properties" nocase
        $dts = "export interface ClientInfo"
    condition:
        $build and 2 of ($p*) and not $dts
}

rule discord_selfbot_client_headers
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: sends the headers of the Discord app of a user"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/aiko-chan-ai/discord.js-selfbot-v13 https://github.com/Merubokkusu/Discord-S.C.U.M"
    strings:
        $super = "x-super-properties" nocase
        $h1 = "x-context-properties" nocase
        $h2 = "x-captcha-key" nocase
        $h3 = "x-captcha-rqtoken" nocase
        $h4 = "x-discord-locale" nocase
        $h5 = "x-discord-timezone" nocase
        $h6 = "x-debug-options" nocase
        $h7 = "x-fingerprint" nocase
        $h8 = "sec-ch-ua" nocase
        $h9 = "sec-fetch-site" nocase

        $b1 = "eyJvcyI6IldpbmRvd3Mi"
        $b2 = "eyJvcyI6Ik1hYyBPUyBYIi"
        $b3 = "eyJvcyI6IkxpbnV4Ii"
        $b4 = "eyJvcyI6ICJXaW5kb3dzIi"
        $b5 = "eyJvcyI6IkFuZHJvaWQi"
        $b6 = "eyJvcyI6ImlPUyIs"
    condition:
        $super and (2 of ($h*) or any of ($b*))
}

rule discord_selfbot_user_endpoints
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: uses Discord endpoints that only user accounts have"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/dolfies/discord.py-self https://github.com/Merubokkusu/Discord-S.C.U.M"
    strings:

        $e1 = "users/@me/affinities/"
        $e2 = "users/@me/billing/"
        $e3 = "users/@me/library"
        $e4 = "users/@me/settings-proto/"
        $e5 = "users/@me/remote-auth"
        $e6 = "entitlements/gift-codes"
        $e7 = "users/@me/mfa/"
        $e8 = "friend-suggestions"
        $e9 = "/auth/fingerprint"
        $e10 = "users/@me/burst-credits"
        $e11 = "users/@me/survey"
        $e12 = "hypesquad/online"
        $e13 = "users/@me/guilds/premium/subscription"
    condition:
        3 of them
}

rule discord_selfbot_redeem_gift
{
    meta:
        category = "selfbot"
        reason = "Nitro sniper: redeems Discord gift codes with a user account"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/Vedza/NitroSniper https://github.com/dfrnoch/discord-sniper"
    strings:
        $redeem = /entitlements\/gift-codes\/[^\n]{1,60}\/redeem/
        $split1 = "entitlements/gift-codes/"
        $split2 = "/redeem"
        $pay    = "payment_source_id"
    condition:
        $redeem or ($split1 and $split2 and $pay)
}

rule discord_selfbot_quests
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: completes Discord quests automatically"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/syntaxixr/OrbSniper"
    strings:
        $q = "/quests/"
        $a = "video-progress"
        $b = "/enroll"
        $c = "claim-reward"
        $d = "stream_key"
        $e = "PLAY_ON_DESKTOP"
        $f = "WATCH_VIDEO"
        $g = "enrolled_at"
    condition:
        $q and 3 of ($a, $b, $c, $d, $e, $f, $g)
}

rule discord_selfbot_identify_state
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: connects to Discord as a user account (client state)"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/dolfies/discord.py-self https://github.com/aiko-chan-ai/discord.js-selfbot-v13"
    strings:
        $cap = "capabilities" fullword
        $cs  = "client_state" fullword
        $s1  = "guild_versions" fullword
        $s2  = "highest_last_message_id" fullword
        $s3  = "read_state_version" fullword
        $s4  = "user_guild_settings_version" fullword
        $s5  = "user_settings_version" fullword
        $s6  = "private_channels_version" fullword
        $s7  = "api_code_version" fullword
    condition:
        $cap and $cs and any of ($s*)
}

rule discord_selfbot_onliner
{
    meta:
        category = "selfbot"
        reason = "Token onliner: keeps a user account online or in a voice channel"
        level = "certain"
        scope = "source"
        reference = "https://github.com/SealedSaucer/Voicecord https://github.com/SealedSaucer/Online-Forever"
    strings:

        $gw      = /gateway\.discord\.gg\/?\?[^\n]{0,20}v=(8|9|1[0-9])/
        $browser = /\$?browser["']?\s{0,3}:\s{0,3}["'](Google Chrome|Chrome|Firefox|Mozilla Firefox|Discord Client|Opera|Edge|Safari|Windows 1[01])["']/ nocase
        $token   = /["']?token["']?\s{0,3}:/ nocase
        $op2     = /["']?op["']?\s{0,3}:\s{0,3}2\b/
        $intents = "intents" nocase
    condition:
        filesize < 300KB and $gw and $browser and $token and $op2 and not $intents
}

rule discord_selfbot_qr_login
{
    meta:
        category = "selfbot"
        reason = "Logs in to user accounts through the Discord QR code login"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/aiko-chan-ai/discord.js-selfbot-v13 (RemoteAuth)"
    strings:
        $gw = "remote-auth-gateway.discord.gg"
        $a  = "encoded_public_key"
        $b  = "nonce_proof"
        $c  = "encrypted_user_payload"
        $d  = "pending_remote_init"
        $e  = "encrypted_token"
        $f  = "pending_ticket"
    condition:
        $gw and 2 of ($a, $b, $c, $d, $e, $f)
}

rule discord_selfbot_raw_requests
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: calls Discord functions that only user accounts have"
        level = "certain"
        scope = "source"
        reference = "https://github.com/maxi-schaefer/Chronos-Nuker https://github.com/Wildric-Auric/MidJourney-Wrapper"
    strings:

        $u1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?users\/@me\/(relationships|settings|settings-proto|notes|affinities|library|billing|remote-auth|mfa|profile)\b/ nocase

        $u2 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?interactions["'`]/ nocase
        $k1 = "session_id"
        $k2 = "application_id"
        $auth = "authorization" nocase
        $oauth = "Bearer "
    condition:
        filesize < 5MB and $auth and (($u1 and not $oauth) or ($u2 and all of ($k*)))
}

rule discord_selfbot_go_live
{
    meta:
        category = "selfbot"
        reason = "Self-bot code: streams video (Go Live) with a user account"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/Discord-RE/Discord-video-stream"
    strings:
        $a = "STREAM_CREATE"
        $b = "STREAM_SERVER_UPDATE"
        $c = "stream_key"
        $d = "preferred_region"
        $e = "rtc_server_id"
        $f = "self_video"
        $g = "rtc_connection_id"

        $s1 = "STREAM_SET_PAUSED"
        $s2 = /(op|opcode)["']?\s{0,3}[:=]\s{0,3}(18|22)\b/
    condition:
        $a and $b and 2 of ($c, $d, $e, $f, $g) and any of ($s*) and $d
}

rule discord_selfbot_js_library
{
    meta:
        category = "selfbot"
        reason = "Self-bot library (discord.js-selfbot or a copy)"
        level = "certain"
        scope = "source,package"
        reference = "https://www.npmjs.com/search?q=keywords:selfbot"
    strings:

        $use = /(require\(|from|import\(?|"name":)\s{0,3}["'`](@[a-z0-9_.-]{1,40}\/)?(discord\.?js-self-?bott?|djs-self-?bot|discordjs-selfbot|selfbot-discord|discord-selfbot|discord\.js-self|discord-self-lite|discord-user-bots|discord-self|phoenix-selfbot|eris-self|discord\.self|discord\.selfbot)([.-][a-z0-9.-]{1,40})?["'`]/
        $dep = /["'](@[a-z0-9_.-]{1,40}\/)?(discord\.?js-self-?bott?|djs-self-?bot|discordjs-selfbot|selfbot-discord|discord\.js-self|discord-self-lite|discord-user-bots|phoenix-selfbot|eris-self)([.-][a-z0-9.-]{1,40})?["']\s{0,3}:\s{0,3}["'](\^|~|>=|\d|latest|npm:|github:|git\+|https:|file:)/
        $alias = /["']npm:(@[a-z0-9_.-]{1,40}\/)?(discord\.?js-self-?bott?|djs-self-?bot|discordjs-selfbot|selfbot-discord)/
        $scope = /["'`]@discord-selfbot\/(core|rest|ws|voice)["'`]/
        $video = /["'`]@dank074\/discord-(video-stream|live)["'`]/
    condition:
        any of them
}

rule discord_selfbot_js_library_generic
{
    meta:
        category = "selfbot"
        reason = "Loads a module that calls itself a self-bot library"
        level = "strong"
        scope = "source,package"
    strings:
        $use = /(require\(|from|import\(?)\s{0,3}["'`](@[a-z0-9_.-]{1,40}\/)?[a-z0-9_.-]{0,40}self-?bot[a-z0-9_.-]{0,40}["'`]/ nocase
        $anti = /anti[-_ ]?self-?bot/ nocase
        $kw  = /"keywords":\s{0,3}\[[^\]]{0,300}"(discord-)?self-?bots?"/
        $dc  = "discord" nocase
    condition:
        not $anti and ($use or ($kw and $dc))
}

rule discord_selfbot_py_library
{
    meta:
        category = "selfbot"
        reason = "Self-bot library (discord.py-self, selfcord or discum)"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/dolfies/discord.py-self https://pypi.org/project/selfcord.py/ https://pypi.org/project/discum/"
    strings:
        $imp1 = /(^|\n)[ \t]{0,40}(import|from) (selfcord|discum|discord_self)\b/
        $req1 = /(^|\n)(discord\.py-self|discord-py-self|discord-self|selfcord(\.py)?|discum)(\[[a-z,]{1,30}\])?[ \t]{0,3}([=<>~!]=?[^\n]{1,40}|@ [^\n]{1,120})?\r?(\n|$)/
        $req2 = /["'](discord\.py-self|discord-py-self|selfcord\.py|discum)["']?(\[[a-z,]{1,30}\])?[ \t]{0,3}([=<>~]=|["'])/
        $git  = /github\.com\/(dolfies\/discord\.py-self|Merubokkusu\/discum|Merubokkusu\/Discord-S\.C\.U\.M|Shell1010\/Selfcord)/ nocase
        $meta = /(^|\n)Name: (discord\.py-self|discord-py-self|discord-self|selfcord(\.py)?|discum)\r?\n/
        $install = /pip3? install [^\n]{0,60}(discord\.py-self|selfcord|discum)\b/
        $doc = "discord.py-self is a"
    condition:
        any of ($imp1, $req1, $req2, $meta, $install) or ($git and $doc)
}

rule discord_selfbot_py_login
{
    meta:
        category = "selfbot"
        reason = "Self-bot: starts discord.py with a user account"
        level = "certain"
        scope = "source"
        reference = "https://github.com/appu1232/Discord-Selfbot https://github.com/cgrok/selfbot.py"
    strings:
        $ctor = /(Bot|Client|AutoShardedBot)\([^\n]{0,200}self_?bot\s{0,3}=\s{0,3}True/ nocase
        $ctor_ml = /(Bot|Client)\(\s{0,40}([a-z_]{1,30}\s{0,3}=[^\n]{1,120}\n\s{0,40}){1,8}self_?bot\s{0,3}=\s{0,3}True/ nocase
        $run  = /\.(run|login|start)\([^\n]{1,120},\s{0,5}bot\s{0,3}=\s{0,3}False/
    condition:
        any of them
}

rule discord_selfbot_token_login_script
{
    meta:
        category = "selfbot"
        reason = "Uses or extracts a Discord user token in the browser client"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/moom825/Discord-QR-Token-Grabber https://github.com/NightfallGT/Discord-QR-Scam"
    strings:
        $wp1  = "webpackChunkdiscord_app"
        $wp2  = "webpackJsonp"
        $get  = "getToken"
        $ls   = /localStorage\.token\s{0,3}=/
        $ifr  = /contentWindow\.localStorage/
        $dc   = /discord(app)?\.com\/(login|app|channels)/
    condition:
        ($wp1 and $get) or ($wp2 and $get and $dc) or ($ls and $ifr and $dc)
}

rule discord_selfbot_farm
{
    meta:
        category = "selfbot"
        reason = "Automatic farming in another bot (OwO, Dank Memer, Poketwo or Mudae)"
        level = "strong"
        scope = "source,package"
        reference = "https://github.com/Kiy0w0/owomizu https://github.com/kyan0045/CatchTwo https://github.com/misutesu-desu/MudaRemote"
    strings:
        $owo   = "408785106942164992"
        $dank  = "270904126974590976"
        $poke  = "716390085896962058"
        $mudae = "432610292342587392"
        $o1 = /owo ?(hunt|battle|pray|curse)["'`]/ nocase
        $o2 = "are you a real human" nocase
        $o3 = "huntbot" nocase
        $d1 = /["'`]pls (beg|hunt|fish|dig|search|crime|postmemes|deposit)/ nocase
        $d2 = "postmemes" nocase
        $p1 = /(716390085896962058>|p!) ?(c|catch|h|hint) /
        $p2 = "wrong pok" nocase
        $m1 = /["'`]\$(wa|ha|ma|wg|hg|mg|tu|daily|rolls|dk)["'`]/
        $m2 = "kakera" nocase
        $s1 = "sendSlash"
        $s2 = /self_?bot/ nocase
        $s3 = "captcha" nocase
    condition:
        ($owo and 2 of ($o1, $o2, $o3, $s1, $s2, $s3)) or ($dank and 1 of ($d1, $d2) and 1 of ($s*)) or
        ($poke and 1 of ($p1, $p2) and 1 of ($s*)) or ($mudae and $m1 and $m2)
}

rule discord_selfbot_memory_client
{
    meta:
        category = "selfbot"
        reason = "Running self-bot: identifies to Discord as the app of a user"
        level = "certain"
        scope = "memory"
        reference = "https://github.com/aiko-chan-ai/discord.js-selfbot-v13 https://github.com/dolfies/discord.py-self"
    strings:

        $i1 = /"client_build_number": ?[0-9]{5,7}[,}]/ ascii wide
        $i2 = /"release_channel": ?"(stable|ptb|canary|googleRelease)"/ ascii wide

        $b1 = "eyJvcyI6IldpbmRvd3Mi" ascii wide
        $b2 = "eyJvcyI6Ik1hYyBPUyBYIi" ascii wide
        $b3 = "eyJvcyI6IkxpbnV4Ii" ascii wide
        $b4 = "eyJvcyI6ICJXaW5kb3dzIi" ascii wide
        $b5 = "eyJvcyI6IkFuZHJvaWQi" ascii wide
        $b6 = "eyJvcyI6ImlPUyIs" ascii wide

        $c1 = "x-captcha-rqtoken" ascii wide nocase
        $c2 = "remote-auth-gateway.discord.gg" ascii wide
        $c3 = "x-context-properties" ascii wide nocase
        $c4 = "client_heartbeat_session_id" ascii wide
        $c5 = "entitlements/gift-codes" ascii wide
        $c6 = "x-super-properties" ascii wide nocase
        $c7 = "client_event_source" ascii wide
        $c8 = "native_build_number" ascii wide
        $c9 = "user_guild_settings_version" ascii wide
    condition:
        all of ($i*) and ((any of ($b*) and 4 of ($c*)) or 6 of ($c*))
}

rule discord_selfbot_memory_ready
{
    meta:
        category = "selfbot"
        reason = "Running self-bot: Discord treats this login as a user account"
        level = "certain"
        scope = "memory"
        reference = "https://docs.discord.food/topics/gateway-events#ready"
    strings:

        $r1 = "friend_suggestion_count" ascii wide fullword
        $r2 = "analytics_token" ascii wide fullword
        $r3 = "auth_session_id_hash" ascii wide fullword
        $r4 = "user_settings_proto" ascii wide fullword
        $r5 = "user_guild_settings" ascii wide fullword
        $r6 = "static_client_session_id" ascii wide fullword
        $r7 = "guild_experiments" ascii wide fullword
        $r8 = "connected_accounts" ascii wide fullword
        $r9 = "notification_settings" ascii wide fullword
        $l1 = "client_build_number" ascii wide fullword
        $l2 = "x-super-properties" ascii wide nocase
        $l3 = /"release_channel": ?"(stable|ptb|canary)"/ ascii wide
    condition:
        6 of ($r*) and 2 of ($l*)
}

rule discord_selfbot_memory_ready_only
{
    meta:
        category = "selfbot"
        reason = "Possible running self-bot: login data of a user account in memory"
        level = "strong"
        scope = "memory"
        reference = "https://docs.discord.food/topics/gateway-events#ready"
    strings:
        $r1 = "friend_suggestion_count" ascii wide fullword
        $r2 = "analytics_token" ascii wide fullword
        $r3 = "auth_session_id_hash" ascii wide fullword
        $r4 = "user_settings_proto" ascii wide fullword
        $r5 = "user_guild_settings" ascii wide fullword
        $r6 = "static_client_session_id" ascii wide fullword
        $r7 = "guild_experiments" ascii wide fullword
        $r8 = "connected_accounts" ascii wide fullword
        $r9 = "notification_settings" ascii wide fullword
    condition:
        6 of them
}

private rule discord_loop_delete_channels
{
    strings:
        $py  = /\.(text_|voice_)?(channels|categories)\)?\s{0,3}:\s[^#]{0,180}\.delete\(/
        $js1 = /channels(\.cache)?(\.filter\([^\n]{0,100}\))?\.(forEach|map|each)\([^#]{0,180}\.delete\(/
        $js2 = /\sof [^\n]{0,40}channels(\.cache)?(\.values\(\))?\s?\)[^#]{0,180}\.delete\(/
    condition:
        any of them
}

private rule discord_loop_delete_roles
{
    strings:
        $py  = /\.roles\)?\s{0,3}:\s[^#]{0,180}\.delete\(/
        $js1 = /roles(\.cache)?(\.filter\([^\n]{0,100}\))?\.(forEach|map|each)\([^#]{0,180}\.delete\(/
        $js2 = /\sof [^\n]{0,40}roles(\.cache)?(\.values\(\))?\s?\)[^#]{0,180}\.delete\(/
    condition:
        any of them
}

private rule discord_loop_delete_emojis
{
    strings:
        $py  = /\.(emojis|stickers)\)?\s{0,3}:\s[^#]{0,180}\.delete\(/
        $js1 = /(emojis|stickers)(\.cache)?\.(forEach|map|each)\([^#]{0,180}\.delete\(/
    condition:
        any of them
}

private rule discord_loop_ban_everyone
{
    strings:

        $py  = /([gG]uild|[sS]erver)\w{0,12}\.members\)?\s{0,3}:\s[^#]{0,200}\.(ban|kick)\(/
        $py2 = /get_all_members\(\)\)?\s{0,3}:\s[^#]{0,200}\.(ban|kick)\(/
        $js1 = /([gG]uild|[sS]erver)\w{0,12}\.members(\.cache)?(\.filter\([^\n]{0,100}\))?\.(forEach|map|each|array)\([^#]{0,200}\.(ban|kick)\(/
        $js2 = /members\.fetch\(\)\)?\.then\([^#]{0,80}\.(forEach|map|each)\([^#]{0,200}\.(ban|kick)\(/
    condition:
        any of them
}

private rule discord_loop_create
{
    strings:
        $py  = /(range\([^\n]{1,50}\)|while True|while 1)\s{0,3}:\s[^#]{0,220}create_(text_channel|voice_channel|category|role)\(/
        $py2 = /create_(text_channel|voice_channel|category|role)\([^\n]{0,120}\) for \w{1,12} in range\(/
        $js1 = /for\s?\(\s?(let|var|const)?\s?\w{1,12}\s?=\s?[01];[^\n]{3,60}\)[^#]{0,200}(\.(channels|roles)\.create|createChannel|createRole)\(/
        $js2 = /while\s?\((true|1|!0)\)[^#]{0,200}(\.(channels|roles)\.create|createChannel|createRole)\(/
    condition:
        any of them
}

private rule discord_everyone_spam
{
    strings:
        $py = /(range\([^\n]{1,50}\)|while True|while 1)\s{0,3}:\s[^#]{0,200}(@everyone|spam_?mess|SPAM_MESS)/
        $js = /\.send\([^\n]{0,60}@everyone/
        $js2 = /content["']?\s{0,3}:\s{0,3}["'`]@everyone/
        $r  = /"content"\s{0,3}:\s{0,3}f?["']@everyone/
    condition:
        any of them
}

rule discord_nuke_loops
{
    meta:
        category = "nuke"
        reason = "Nuke bot: bans all members and deletes all channels, plus more destruction"
        level = "certain"
        scope = "source"
        reference = "https://github.com/topics/discord-nuker (9P9/Discord-Nuker, Zashiraa/GtsNuker, cintagram/Pulse_Nuker)"
    condition:
        filesize < 1MB and discord_loop_ban_everyone and discord_loop_delete_channels and
        (discord_loop_delete_roles or discord_loop_delete_emojis or discord_loop_create)
}

rule discord_nuke_wipe_and_spam
{
    meta:
        category = "nuke"
        reason = "Nuke bot: deletes all channels and roles, mass creates new ones and spams @everyone"
        level = "certain"
        scope = "source"
        reference = "https://github.com/TransitVan/Discord-Nuker https://github.com/9P9/Discord-Nuker"
    strings:
        $w = /\b(nuk(e|er|ed|ing)|wizz(ed)?|raid(ed|er)?|fucked|destroy(ed)?|hacked)\b/ nocase
        $anti = /anti[-_ ]?(nuke|raid|wizz)|backup/ nocase
    condition:
        filesize < 1MB and discord_loop_delete_channels and discord_loop_delete_roles and discord_loop_create and
        discord_everyone_spam and $w and not $anti
}

rule discord_nuke_loops_no_ban
{
    meta:
        category = "nuke"
        reason = "Possible nuke bot: deletes channels, mass creates channels or roles and spams @everyone"
        level = "strong"
        scope = "source"
        reference = "https://github.com/topics/discord-nuker (TransitVan/Discord-Nuker, Kafusz/Kafusz-Raider)"
    strings:
        $w = /\b(nuk(e|er|ed|ing)|wizz(ed)?|raider|spam_?message|messages_?per_?channel)\b/ nocase
        $anti = /anti[-_ ]?(nuke|raid|wizz)|backup/ nocase
    condition:
        filesize < 1MB and discord_loop_delete_channels and discord_loop_create and
        (discord_everyone_spam or discord_loop_ban_everyone or ($w and not $anti))
}

rule discord_nuke_ban_and_wipe
{
    meta:
        category = "nuke"
        reason = "Bans or kicks all members of a server in a loop"
        level = "hint"
        scope = "source"
    condition:
        filesize < 1MB and discord_loop_ban_everyone
}

private rule discord_rest_destruction
{
    strings:
        $api   = /discord(app)?\.com\/api/
        $delch = /delete[^\n]{0,70}\/channels\/[^\n\/]{1,50}["'`]/ nocase
        $newch = /post[^\n]{0,70}\/guilds\/[^\n\/]{1,50}\/channels["'`]/ nocase
        $ban   = /put[^\n]{0,70}\/guilds\/[^\n\/]{1,50}\/bans\/[^\n\/]{1,50}["'`]/ nocase
        $delro = /delete[^\n]{0,70}\/guilds\/[^\n\/]{1,50}\/roles\/[^\n\/]{1,50}["'`]/ nocase
        $newro = /post[^\n]{0,70}\/guilds\/[^\n\/]{1,50}\/roles["'`]/ nocase
        $t1 = "Thread(target"
        $t2 = "ThreadPoolExecutor"
        $t3 = "asyncio.gather"
        $t4 = "create_task("
        $t5 = "Promise.all"
        $t6 = ".start()"
        $t7 = "setInterval("
        $t8 = "concurrent.futures"
    condition:
        filesize < 1MB and $api and any of ($t*) and 3 of ($delch, $newch, $ban, $delro, $newro)
}

rule discord_nuke_rest
{
    meta:
        category = "nuke"
        reason = "Nuke tool: mass bans, deletes and creates channels through the Discord API"
        level = "certain"
        scope = "source"
        reference = "https://github.com/notspeezy/x444-Nuker https://github.com/muzfr/nuker https://github.com/Yashhero/YASH-X-NUKER"
    strings:
        $w1 = /\bnuk(e|er|ed|ing)\b/ nocase
        $w2 = /\b(mass|all)[ _-]?(ban|kick|dm)\b|\b(ban|kick)[ _-]?all\b|massban/ nocase
        $w3 = /spam[ _-]?(channel|message|role|webhook)|(channel|message|role|webhook)s?[ _-]?spam/ nocase
        $w4 = "@everyone"
        $w5 = /\b(wizz|raider)\b/ nocase
        $ask = /(input|prompt|question)\(/
        $anti = /anti[-_ ]?(nuke|raid|wizz)/ nocase
    condition:
        discord_rest_destruction and 2 of ($w*) and $ask and not $anti
}

rule discord_nuke_rest_unnamed
{
    meta:
        category = "nuke"
        reason = "Possible nuke tool: many destructive Discord API calls in parallel"
        level = "strong"
        scope = "source"
    strings:
        $lib = "Route("
    condition:
        discord_rest_destruction and not $lib
}

rule discord_nuke_menu
{
    meta:
        category = "nuke"
        reason = "Nuke tool: console menu with mass ban, channel and spam functions"
        level = "certain"
        scope = "source"
        reference = "https://github.com/TT-Tutorials/GANG-Nuker https://github.com/Nyxoy201/nebula https://github.com/6js3/darknode-nuke-tool"
    strings:
        $m1 = /\b(mass )?ban (all|members|everyone)\b|\bmass ban\b/ nocase
        $m2 = /\bkick (all|members|everyone)\b|\bmass kick\b/ nocase
        $m3 = /\b(delete|nuke|remove) (all )?channels\b/ nocase
        $m4 = /\b(create|spam|mass) channels\b|\bchannel spam/ nocase
        $m5 = /\b(delete|nuke|remove) (all )?roles\b/ nocase
        $m6 = /\b(create|spam|mass) roles\b|\brole spam/ nocase
        $m7 = /\bwebhook spam(mer)?\b|\bspam webhooks?\b/ nocase
        $m8 = /\b(mass|spam) dm\b|\bdm (all|spam(mer)?)\b/ nocase
        $m9 = /\b(server|full|auto|account) nuke(r)?\b|\bnuke (server|account)\b/ nocase
        $m10 = /\btoken (nuker|fucker|disabler|joiner|raider)\b/ nocase
        $ask = /\b(input|question|prompt)\(/
        $con = /(colorama|pystyle|Colorate|\\033\[|\\x1b\[|chalk|gradient|os\.system|console\.log|Fore\.)/
        $anti = /anti[-_ ]?(nuke|raid|wizz)/ nocase
        $dc = "discord" nocase
    condition:
        filesize < 1MB and 5 of ($m*) and ($m9 or $m10 or $m7 or $m4) and $ask and $con and $dc and not $anti
}

rule discord_raid_token_joiner
{
    meta:
        category = "raid"
        reason = "Token joiner: joins servers with many user accounts"
        level = "certain"
        scope = "source"
        reference = "https://github.com/bcmeireles/Discord-AIO-Panel https://github.com/AtsuageZ/NothingRaider"
    strings:

        $join = /post\(\s{0,40}f?["'`]https:\/\/(canary\.|ptb\.)?discord(app)?\.com\/api\/(v\d{1,2}\/)?invites?\// nocase
        $list1 = "tokens.txt" nocase
        $list2 = /for \w{1,20} in (\w{1,20}\.)?tokens\b/ nocase
        $list3 = /tokens\.(forEach|map)\(/ nocase
        $list4 = /of (\w{1,20}\.)?tokens\)/ nocase
    condition:
        filesize < 2MB and $join and any of ($list*)
}

rule discord_raid_token_spam
{
    meta:
        category = "raid"
        reason = "Possible raid tool: sends messages or requests with a list of accounts"
        level = "strong"
        scope = "source"
        reference = "https://github.com/NightfallGT/Discord-Raider-Pro https://github.com/NotTiie/XSpammer"
    strings:
        $list1 = "tokens.txt" nocase
        $list2 = /for \w{1,20} in (\w{1,20}\.)?tokens\b/ nocase
        $list3 = /tokens\.(forEach|map)\(/ nocase
        $a1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?channels\/[^\n]{1,60}\/(messages|typing)/
        $a2 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?users\/@me\/(channels|relationships)/
        $a3 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?invites?\//
        $t1 = "Thread("
        $t2 = "ThreadPoolExecutor"
        $t3 = /while (True|1):/
        $t4 = "setInterval("
        $t5 = "asyncio.gather"
        $s  = /(spam|raid|flood)/ nocase
    condition:
        filesize < 2MB and any of ($list*) and any of ($a*) and any of ($t*) and $s
}

rule discord_raid_menu
{
    meta:
        category = "raid"
        reason = "Raid tool: console menu with token joiner, spammer and similar functions"
        level = "certain"
        scope = "source"
        reference = "https://github.com/BitStore-dev/BitRaider https://github.com/DeadBread76/Raid-Toolbox https://github.com/GalackQSM/Saturne"
    strings:
        $m1 = /\b(token|server|mass|guild) ?joiner\b/ nocase
        $m2 = /\b(token|server|mass|guild) ?leaver\b/ nocase
        $m3 = /\b(channel|message|server|dm|text) ?spammer\b/ nocase
        $m4 = /\bfriend(er| ?spammer| ?request ?spammer)\b/ nocase
        $m5 = /\b(reaction|react) ?(spammer|adder)\b|\bmass ?react(ion)?\b/ nocase
        $m6 = /\btoken ?(checker|disabler|nuker|raider|fucker|grabber)\b/ nocase
        $m7 = /\b(vc|voice|voice chat) ?(spammer|joiner)\b/ nocase
        $m8 = /\bwebhook ?(spammer|deleter|destroyer)\b/ nocase
        $m9 = /\b(typing|embed|thread|role|ping|group ?chat|gc) ?spammer\b/ nocase
        $m10 = /\bnitro ?(generator|gen|sniper)\b/ nocase
        $m11 = /\bmass ?(dm|report|mention)\b/ nocase
        $ask = /\b(input|question|prompt|mainloop|Button|exec_|InquirerPy)\(/
        $anti = /anti[-_ ]?(nuke|raid|spam|wizz)/ nocase
    condition:
        filesize < 2MB and 4 of ($m*) and $ask and not $anti
}

rule discord_raid_webhook_flood
{
    meta:
        category = "raid"
        reason = "Possible webhook spammer"
        level = "strong"
        scope = "source"
        reference = "https://github.com/ktn1703/Tool-Raid-Webhook"
    strings:
        $w = /webhook/ nocase
        $loop1 = /(range\([^\n]{1,50}\)|while True|while 1)\s{0,3}:\s[^#]{0,260}(post|execute|send)\([^\n]{0,60}(webhook|hook|url)/ nocase
        $loop2 = /(while\s?\((true|1|!0)\)|setInterval\()[^#]{0,260}(post|fetch|request|send)\([^\n]{0,60}(webhook|hook)/ nocase
        $n = /\b(web)?hooks?[ _-]?(spam|flood|raid|nuk)(mer|ming|er)?|\b(spam|flood|raid|nuke)[ _-]?(web)?hooks?\b/ nocase
        $ask = /\b(input|question|prompt)\(/
        $anti = /anti[-_ ]?(nuke|raid|spam|wizz|webhook)/ nocase
        $list = "webhooks.txt"
        $msgs = "messages.txt"
        $api = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks/
    condition:
        filesize < 1MB and $w and ((any of ($loop*) and $n and $ask and not $anti) or ($list and $api and ($msgs or $n or #list > 1)))
}

rule discord_raid_dm_everyone
{
    meta:
        category = "raid"
        reason = "Sends a direct message to every member of a server"
        level = "hint"
        scope = "source"
    strings:
        $py = /[gG]uild\w{0,12}\.members\)?\s{0,3}:\s[^#]{0,200}\bm(ember)?\.send\(/
        $js = /[gG]uild\w{0,12}\.members(\.cache)?(\.filter\([^\n]{0,100}\))?\.(forEach|map|each)\([^#]{0,200}\bm(ember)?(\.user)?\.send\(/
        $rest = "/users/@me/channels"
        $rid  = "recipient_id"
        $loop = /for \w{1,20} in \w{0,20}(members|users|user_?ids)\b/ nocase
    condition:
        filesize < 1MB and ($py or $js or ($rest and $rid and $loop))
}

rule discord_stealer_token_grabber
{
    meta:
        category = "stealer"
        reason = "Token stealer: reads Discord tokens from browser and app data"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/mouadessalim/CookedGrabber https://github.com/SkilledDC/token-grabber https://github.com/piotr-ginal/discord-token-grabber"
    strings:
        $db1 = /Local Storage["'\\\/, ]{1,8}leveldb/ nocase

        $re1 = /\[\\{1,2}w-?_?\\?-?\]\{2[0-9](,2[0-9])?\}\\{0,2}\.\[\\{1,2}w-?_?\\?-?\]\{6\}/
        $re2 = /mfa\\{0,2}\.\[\\{1,2}w[_-]?\\?-?\]\{8[0-9]\}/
        $re3 = "dQw4w9WgXcQ:"
        $x1 = "encrypted_key"
        $x2 = "CryptUnprotectData"
        $x3 = /discord(canary|ptb|development)/ nocase
        $x4 = "LOCALAPPDATA" nocase
        $x5 = "APPDATA"
        $x6 = /api\/webhooks\// nocase
        $x7 = "User Data" nocase
        $x8 = ".ldb"
        $h1 = /webhook/ nocase
        $h2 = /discord(canary|ptb)[\\\/"', ]{1,8}Local Storage/ nocase
        $h3 = /"?Google"?[^\n]{1,12}"?Chrome"?[^\n]{1,12}"?User Data/ nocase
    condition:
        filesize < 5MB and $db1 and ((any of ($re*) and 2 of ($x*)) or ($h1 and $h2 and $h3))
}

rule discord_stealer_decrypt
{
    meta:
        category = "stealer"
        reason = "Token stealer: decrypts stored browser passwords or tokens"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/mouadessalim/CookedGrabber https://github.com/VertX00D/Vert-Stealer"
    strings:
        $k1 = "encrypted_key"
        $k2 = "CryptUnprotectData"
        $k3 = "os_crypt"
        $d1 = "dQw4w9WgXcQ:"
        $d2 = "Login Data"
        $d3 = /Network[\\\/]{1,4}Cookies/
        $d4 = /Local Storage["'\\\/, ]{1,8}leveldb/ nocase
        $o1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks\// nocase
        $o2 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?users\/@me/
        $o3 = /webhook/ nocase
    condition:
        filesize < 5MB and 2 of ($k*) and any of ($d*) and any of ($o*)
}

rule discord_stealer_client_injection
{
    meta:
        category = "stealer"
        reason = "Token stealer: code that is injected into the Discord app"
        level = "certain"
        scope = "source,package"
        reference = "https://github.com/VertX00D/Vert-Stealer (Injection)"
    strings:
        $core = "discord_desktop_core"
        $a1 = /webhook/ nocase
        $a2 = "executeJavaScript"
        $a3 = "webpackChunkdiscord_app"
        $a4 = "payment-sources"
        $a5 = "onCompleted"
        $a6 = "getToken"
        $a7 = "app.asar"
        $a8 = "premium_type"
    condition:
        $core and $a1 and 2 of ($a2, $a3, $a4, $a5, $a6, $a8) or ($a1 and $a2 and $a3 and $a4 and $a7)
}

rule discord_stealer_account_checker
{
    meta:
        category = "stealer"
        reason = "Checks lists of Discord accounts for payment data or Nitro"
        level = "certain"
        scope = "source"
        reference = "https://github.com/V4NSH4J/FAST-discord-token-checker"
    strings:
        $pay  = /users\/@me\/billing\/(payment-sources|subscriptions)/
        $l1 = "tokens.txt" nocase
        $l2 = /for \w{1,20} in (\w{1,20}\.)?tokens\b/ nocase
        $l3 = /range (\w{1,20}\.)?tokens\b/ nocase
        $l4 = /valid_?tokens?/ nocase
        $l5 = /webhooks?\// nocase
        $lib = "client_build_number"
    condition:
        filesize < 1MB and $pay and any of ($l*) and not $lib
}

rule discord_stealer_token_checker
{
    meta:
        category = "stealer"
        reason = "Possible checker for lists of Discord account tokens"
        level = "strong"
        scope = "source"
        reference = "https://github.com/bcmeireles/Discord-AIO-Panel"
    strings:
        $me = /discord(app)?\.com\/api\/(v\d{1,2}\/)?users\/@me/
        $l1 = "tokens.txt" nocase
        $l2 = /(valid|working|locked|invalid)_?tokens?/ nocase
        $raw = /["']?authorization["']?\s{0,3}[:=]\s{0,3}(token|t|tok|line|TOKEN)\b/ nocase
    condition:
        filesize < 1MB and $me and $l1 and $l2 and $raw
}

rule discord_stealer_account_generator
{
    meta:
        category = "stealer"
        reason = "Generator for Discord accounts"
        level = "certain"
        scope = "source"
    strings:
        $reg = /discord(app)?\.com\/api\/(v\d{1,2}\/)?auth\/register/
        $f1 = "fingerprint" nocase
        $f2 = "captcha" nocase
        $f3 = "date_of_birth"
        $f4 = "consent"
    condition:
        $reg and 2 of ($f*)
}

rule discord_stealer_nitro_generator
{
    meta:
        category = "stealer"
        reason = "Nitro generator: guesses Discord gift codes"
        level = "certain"
        scope = "source"
        reference = "https://github.com/ghostselfbot/ghost (nitro command, for contrast)"
    strings:
        $api = /discord(app)?\.com\/api\/(v\d{1,2}\/)?entitlements\/gift-codes\//
        $r1 = /random\.(choice|choices|sample)\(/
        $r2 = "Math.random()"
        $r3 = "secrets.choice"
        $r4 = "randomBytes("
        $len = /(range\(|k\s{0,2}=\s{0,2}|length\s{0,3}[:=<]\s{0,3}|[<,(]\s?)(16|24)\b/
        $loop = /(while (True|1):|while\s?\((true|1)\)|setInterval\(|Thread\(|for \w{1,12} in range|for\s?\()/
    condition:
        filesize < 1MB and $api and any of ($r*) and $len and $loop
}

rule discord_phishing_qr
{
    meta:
        category = "phishing"
        reason = "Phishing with the Discord QR code login"
        level = "certain"
        scope = "source"
        reference = "https://github.com/NightfallGT/Discord-QR-Scam https://github.com/moom825/Discord-QR-Token-Grabber"
    strings:
        $l1 = /discord(app)?\.com\/login/
        $l2 = "remote-auth-gateway.discord.gg"
        $q1 = /qr[_ -]?code/ nocase
        $b1 = "selenium"
        $b2 = "puppeteer"
        $b3 = "playwright"
        $b4 = "encoded_public_key"
        $t1 = /getToken|localStorage\.token|\btoken\b/
        $n1 = /nitro/ nocase
        $n2 = /(template|overlay|discord_gift|temp\/|final_qr)[^\n]{0,30}\.png/
        $n3 = /api\/webhooks\//
        $n4 = /\bscam\b|token ?grab/ nocase
    condition:
        filesize < 2MB and any of ($l*) and $q1 and any of ($b*) and $t1 and 2 of ($n*)
}

rule discord_phishing_login_page
{
    meta:
        category = "phishing"
        reason = "Fake Discord login page that sends the password to a webhook"
        level = "certain"
        scope = "source"
    strings:
        $t1 = /We(&#39;|&#x27;|&apos;|'|\xe2\x80\x99)re so excited to see you again/ nocase
        $t2 = "Need an account?" nocase
        $t3 = "Log in with QR Code" nocase
        $t4 = /Scan this with the/ nocase
        $pw = /type\s{0,2}=\s{0,2}["'{]{0,2}password/ nocase
        $x1 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?webhooks\//
        $x2 = /discord(app)?\.com\/api\/(v\d{1,2}\/)?auth\/(login|mfa)/
        $x3 = "api.telegram.org/bot"
        $x4 = "remote-auth-gateway.discord.gg"
    condition:
        filesize < 5MB and 2 of ($t*) and $pw and any of ($x*)
}

rule discord_phishing_login_look
{
    meta:
        category = "phishing"
        reason = "Page that looks like the Discord login"
        level = "strong"
        scope = "source"
    strings:
        $t1 = /We(&#39;|&#x27;|&apos;|'|\xe2\x80\x99)re so excited to see you again/ nocase
        $t2 = "Need an account?" nocase
        $t3 = "Log in with QR Code" nocase
        $t4 = /Scan this with the/ nocase
        $pw = /type\s{0,2}=\s{0,2}["'{]{0,2}password/ nocase
        $dc = "discord" nocase
    condition:
        filesize < 5MB and 2 of ($t*) and $pw and $dc
}

rule discord_phishing_gift_page
{
    meta:
        category = "phishing"
        reason = "Page that looks like a Discord Nitro gift"
        level = "strong"
        scope = "source"
    strings:
        $html = /<(html|body|form)\b/ nocase
        $g1 = /(gifted|gift) (you )?a (subscription|month of nitro)|been gifted (a )?(discord )?nitro/ nocase
        $g2 = /(claim( your)?( free)?|get( your)? free|free)( discord)? nitro/ nocase
        $f1 = /type\s{0,2}=\s{0,2}["'{]{0,2}password/ nocase
        $f2 = /(log ?in|connect|sign in) (with|to) (discord|steam)/ nocase
        $dc = "discord" nocase
    condition:
        filesize < 5MB and $html and $dc and any of ($g*) and $f1 and $f2
}
