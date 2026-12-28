CATEGORIES = {
    'stealer': 'Token or password stealer',
    'phishing': 'Phishing page',
    'ddos': 'Attack tool or packet flood',
    'mining': 'Crypto miner',
    'nuke': 'Discord nuke bot',
    'raid': 'Discord raid or spam tool',
    'selfbot': 'Discord self-bot',
    'scanner': 'Network scanner',
    'proxy': 'Proxy server',
    'vpn': 'VPN',
    'tunnel': 'Tunnel',
    'remote': 'Remote shell or desktop',
    'vps': 'Emulated VPS',
    'evasion': 'Hides from the checks',
}
LEVELS = ('certain', 'strong', 'hint')
SCOPES = ('source', 'package', 'binary', 'memory')
ACTIONS = ('stop', 'alert', 'ignore')
HIDDEN = ', hidden in the code'

_ORDER = {name: position for position, name in enumerate(CATEGORIES)}
_RANK = {name: position for position, name in enumerate(LEVELS)}


def clean(text, size):
    text = ''.join(c if c.isprintable() else '?' for c in str(text))
    return text if len(text) <= size else text[:size - 3] + '...'


def finding(category, level, reason, where, rule=None):
    return {
        'category': category,
        'level': level,
        'reason': clean(reason, 120),
        'where': clean(where, 160),
        'rule': rule or clean(reason, 120),
    }


def is_certain(found):
    return any(item['level'] == 'certain' for item in found)


def judge(found, action_of):
    unique = {}
    for item in found:
        if action_of(item['category']) == 'ignore':
            continue
        key = item['category'], item['reason'].removesuffix(HIDDEN)
        if key not in unique or _RANK[item['level']] < _RANK[unique[key]['level']]:
            unique[key] = item

    rules_by_category = {}
    for item in unique.values():
        if item['level'] == 'strong':
            rules_by_category.setdefault(item['category'], set()).add(item['rule'])

    proven = {item['category'] for item in unique.values() if item['level'] == 'certain'}
    proven |= {category for category, rules in rules_by_category.items() if len(rules) > 1}
    stopping = {category for category in proven if action_of(category) == 'stop'}

    items = sorted(unique.values(), key=lambda item: (
        item['category'] not in stopping,
        item['category'] not in proven,
        _RANK[item['level']],
        _ORDER[item['category']],
    ))
    if stopping:
        return 'stop', items
    if proven or rules_by_category:
        return 'alert', items
    return None, items
