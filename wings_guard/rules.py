import os

import yara

from wings_guard.decode import DECODE_MAX, layers, strip_comments, token_accounts
from wings_guard.findings import CATEGORIES, HIDDEN, LEVELS, SCOPES, finding, is_certain

BUILT_IN = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'rules')
WINDOW = 256 << 10
WINDOW_STEP = 192 << 10
WINDOW_FROM = 300 << 10


class RuleError(Exception):
    pass


def rule_files(*folders):
    files = {}
    for number, folder in enumerate(folders):
        if folder and os.path.isdir(folder):
            for name in sorted(os.listdir(folder)):
                if name.endswith(('.yar', '.yara')):
                    files[f'{number}/{name}'] = os.path.join(folder, name)
    return files


class Rules:
    def __init__(self, extra=None):
        try:
            self.compiled = yara.compile(filepaths=rule_files(BUILT_IN, extra))
        except yara.Error as error:
            raise RuleError(str(error)) from None
        self.table = [self._describe(rule) for rule in self.compiled if not rule.is_private]

    @staticmethod
    def _describe(rule):
        meta = rule.meta
        scopes = [scope.strip() for scope in str(meta.get('scope', '')).split(',')]
        problems = [name for name, valid in (
            ('category', meta.get('category') in CATEGORIES),
            ('level', meta.get('level') in LEVELS),
            ('scope', all(scope in SCOPES for scope in scopes)),
            ('reason', bool(meta.get('reason'))),
        ) if not valid]
        if problems:
            raise RuleError(f'rule {rule.identifier}: missing or wrong {", ".join(problems)}')
        return {
            'rule': rule.identifier,
            'category': meta['category'],
            'level': meta['level'],
            'scope': scopes,
            'reason': meta['reason'],
        }

    @staticmethod
    def _findings(matches, scope, where):
        found = []
        for match in matches:
            meta = match.meta
            scopes = [name.strip() for name in meta['scope'].split(',')]
            if scope in scopes:
                found.append(finding(meta['category'], meta['level'], meta['reason'], where, match.rule))
            elif scope == 'package' and 'source' in scopes and meta['level'] == 'certain':
                found.append(finding(meta['category'], 'strong', meta['reason'], where, 'package code'))
        return found

    def match_data(self, data, scope, where):
        try:
            return self._findings(self.compiled.match(data=data, timeout=30), scope, where)
        except yara.Error:
            return []

    def match_descriptor(self, descriptor, scope, where):
        try:
            matches = self.compiled.match(filepath=f'/proc/self/fd/{descriptor}', timeout=60)
            return self._findings(matches, scope, where)
        except yara.Error:
            return []

    def match_text(self, data, scope, where):
        found = self.match_data(data, scope, where)
        accounts = token_accounts(data) if scope == 'source' else set()
        if len(data) <= DECODE_MAX:
            for layer in layers(data):
                known = {item['rule'] for item in found}
                for item in self.match_data(layer, scope, where):
                    if item['rule'] not in known:
                        found.append({**item, 'reason': item['reason'] + HIDDEN})
                if scope == 'source':
                    accounts |= token_accounts(layer)
        if scope == 'source' and not is_certain(found):
            known = {item['rule'] for item in found}
            stripped = strip_comments(data)
            if len(stripped) != len(data):
                found += [item for item in self.match_data(stripped, scope, where) if item['rule'] not in known]
            if not is_certain(found) and len(data) > WINDOW_FROM:
                found += self._match_windows(data, scope, where, {item['reason'] for item in found})
        return found, accounts

    def _match_windows(self, data, scope, where, known):
        found = []
        for start in range(0, len(data), WINDOW_STEP):
            for item in self.match_data(data[start:start + WINDOW], scope, where):
                if item['level'] != 'hint' and item['reason'] not in known:
                    known.add(item['reason'])
                    found.append({**item, 'level': 'strong', 'rule': 'part of a big file'})
        return found
