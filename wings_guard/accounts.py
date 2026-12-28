from wings_guard.files import is_settings_or_code
from wings_guard.findings import finding
from wings_guard.web import WebError, request

LOOKUPS = 12
MANY = 5
STRONG_PLACES = ('start command', 'server variables')
AGENT = 'DiscordBot (https://github.com/zsiss/wings-guard, 1.0)'


class Accounts:
    def __init__(self, bot_token, known):
        self._bot_token = bot_token
        self._known = known
        self.learned = {}

    def is_person(self, number):
        key = str(number)
        if key in self._known:
            return self._known[key]
        if key in self.learned:
            return self.learned[key]
        if not self._bot_token:
            return None
        headers = {'Authorization': f'Bot {self._bot_token}', 'User-Agent': AGENT}
        try:
            user = request(f'https://discord.com/api/v10/users/{number}', headers, timeout=10)
            person = not user.get('bot') and not user.get('system')
        except WebError as error:
            if error.status != 404:
                return None
            person = None
        self.learned[key] = person
        return person

    def in_files(self, accounts):
        found = []
        for path, numbers in accounts.items():
            people = sum(self.is_person(number) is True for number in sorted(numbers)[:LOOKUPS])
            if people:
                sure = people >= MANY or path in STRONG_PLACES or is_settings_or_code(path)
                reason = f'Tokens of {people} user accounts' if people > 1 else 'Token of a user account'
                found.append(finding('selfbot', 'certain' if sure else 'strong', reason, path))
        return found

    def in_memory(self, numbers):
        kinds = [self.is_person(number) for number in sorted(numbers)[:LOOKUPS]]
        if True not in kinds:
            return []
        if all(kind is True for kind in kinds):
            return [finding('selfbot', 'certain', 'Signed in with a user account instead of a bot', 'running process')]
        return [finding('selfbot', 'strong', 'Token of a user account in memory', 'running process')]
