"""Distinguish evidence lookup, interpretation and defensive recommendations."""
import re


SERVICES = {
    'ssh': re.compile(r'\b(?:ssh|cowrie)\b', re.I),
    'web': re.compile(r'\bweb\b', re.I),
    'database': re.compile(r'\b(?:database|mysql)\b', re.I),
}
EVIDENCE_ONLY = re.compile(r'\b(?:without (?:using )?(?:ai|ollama)|(?:stored )?evidence[ -]only|'
                           r'only (?:the )?(?:raw|stored) (?:records|events)|(?:use|using) (?:the )?stored evidence only)\b', re.I)
FINDING_FOLLOWUP = re.compile(r'\b(?:why (?:did|do) you (?:reach|conclude|decide|say|find|think)|'
                              r'(?:which|what) evidence(?: records?)? (?:supports?|justif(?:y|ies)) (?:it|that|this|your)|'
                              r'your (?:previous|earlier) (?:finding|conclusion|assessment))\b', re.I)
CHANGE_EVIDENCE = re.compile(r'\b(?:what (?:additional|other|new|further) (?:evidence|records?|logs?|information)|'
                             r'(?:change|revis\w*) (?:your|the|this|that) (?:assessment|conclusion|finding))\b', re.I)
ADVICE = re.compile(r'\b(?:recommend\w*|security (?:actions?|measures?|improvements?)|preventive (?:steps?|actions?)|'
                    r'(?:how (?:can|could|should|do|to)|what can)\b[^.!?;]{0,50}\b(?:prevent\w*|harden\w*|protect\w*|'
                    r'mitigat\w*|secur\w*|block\w*|reduce (?:the |this )?risk)|'
                    r'what (?:should|can|could)\b[^.!?;]{0,55}\b(?:do|check|review|prioriti[sz]e)\b|'
                    r'what (?:to (?:do|check|review) next|next)|next steps?|how (?:should (?:i|we)|to) proceed|'
                    r'should (?:i|we|the admin(?:istrator)?) (?:block|ban|deny|restrict|contain|investigate|escalate))\b', re.I)
RECORD_QUESTION = re.compile(r'^\s*(?:please\s+)?(?:how many|count|show|list|display|give me|what (?:did|was|were)|'
                             r'which\s+(?:(?:ssh|cowrie|web|database|mysql)\s+)?(?:session|attempt|event))\b', re.I)
RECORD_OBJECT = re.compile(r'\b(?:commands?|events?|records?|attempts?|logins?|timeline|sessions?|inputs?|handshakes?|timestamps?|ids?)\b', re.I)
LATEST_DATABASE = re.compile(r'\b(?:latest|most recent|newest|recent)\b[^.!?;]{0,65}\b(?:connections?|handshakes?|protocol activity)\b', re.I)
INTENT_BREAK = re.compile(r'[.!?;](?:\s+|$)|,?\s+(?:and|also|then)\s+(?=(?:do\b|does\b|did\b|are\b|is\b|assess\b|explain\b|'
                          r'evaluate\b|analy[sz]e\b|interpret\b|recommend\b|tell me\b|what\b|which\b|why\b|whether\b))', re.I)
ANALYSIS_VERB = re.compile(r'\b(?:analy[sz](?:e|ing|is)|interpret\w*|assess\w*|evaluate\w*|investigate|'
                           r'explain (?:these|those|this|that|their|the|why|how|whether)|look into)\b', re.I)
INTERPRETIVE = re.compile(r'\b(?:behaviou?r|suspicious|dangerous|malicious|risk|intent|motive|significance|'
                          r'concern(?:ed|ing)|worrisome|assessment|severity|implications?|'
                          r'what [^.!?;]{1,70}\b(?:mean|imply|indicate|suggest)|(?:suggest|indicate|consistent with)\b[^.!?;]{0,45}'
                          r'\b(?:attack|compromise|brute[ -]?force|credential stuffing|password guessing)|'
                          r'(?:is|was|could|does) (?:this|that|it|there)\b[^.!?;]{0,40}\b(?:brute[ -]?force|credential stuffing|password guessing|'
                          r'attack|compromise)|\bbrute[ -]?force attack|(?:related|coordinated) attacks?)\b', re.I)
RELATED = re.compile(r'\b(?:across|cross[ -]service|related|correlat\w*|overlap\w*|same actor|same attacker)\b', re.I)
HONEYPOTS = re.compile(r'\b(?:honeypots?|services?|all three)\b', re.I)
OBSERVATIONS = re.compile(r'\b(?:ssh|cowrie|web|database|mysql|honeypots?|session|attempt|commands?|shell inputs?|'
                          r'connection|handshake|events?|activity|source|ip|behaviou?r|patterns?|evidence|findings?)\b', re.I)
RECORDED_ACCESS = re.compile(r'\b(?:has anyone|was there|did (?:the client|this|that|it|anyone))\b[^.!?;]{0,110}'
                             r'\b(?:successfully access\w*|authenticat\w*|execut\w* sql|data theft)\b', re.I)
TIMELINE_LOOKUP = re.compile(r'\b(?:timeline|chronolog\w*|order of events|event sequence)\b', re.I)


def wants_recommendations(question):
    """Return whether the operator asks for a next action or preventive advice."""
    return bool(ADVICE.search(question))


def _service_names(question):
    return {name for name, pattern in SERVICES.items() if pattern.search(question)}


def _asks_for_interpretation(clause, names, selected):
    if CHANGE_EVIDENCE.search(clause) or FINDING_FOLLOWUP.search(clause):
        return False
    if wants_recommendations(clause) and not ANALYSIS_VERB.search(clause):
        return False
    interpretive = bool(INTERPRETIVE.search(clause))
    if RECORD_QUESTION.search(clause) and RECORD_OBJECT.search(clause) and not re.search(
        r'\b(?:assess|interpret|explain|suggest|indicate|imply|significance|behaviou?r|whether)\b', clause, re.I
    ):
        return False
    if not interpretive and (TIMELINE_LOOKUP.search(clause) or RECORDED_ACCESS.search(clause)
                             or ('database' in names and LATEST_DATABASE.search(clause))):
        return False
    if interpretive:
        return True
    return bool(ANALYSIS_VERB.search(clause) and not wants_recommendations(clause)
                and (selected or OBSERVATIONS.search(clause)))


def wants_analysis(question, scope=None):
    """Choose contextual interpretation while leaving direct facts and advice evidence-based."""
    if EVIDENCE_ONLY.search(question):
        return False
    names = _service_names(question)
    selected = scope is not None and scope.get('kind') in ('session', 'event', 'source')
    return any(_asks_for_interpretation(clause.strip(), names, selected) for clause in INTENT_BREAK.split(question))


def analysis_view(question, service=None):
    """Prefer an existing read-only report when it has better evidence for this ask."""
    names = _service_names(question)
    if RELATED.search(question) and (len(names) > 1 or HONEYPOTS.search(question)):
        return 'cross_service'
    if len(names) == 1:
        service = next(iter(names))
    if service == 'ssh' and wants_recommendations(question):
        return 'ssh_priorities'
    if service == 'web' and wants_analysis(question):
        return 'web_brute'
    if service == 'database' and wants_analysis(question):
        return 'database_outcome'
    return None
