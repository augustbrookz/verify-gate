# Changelog: @xyntherium/verify-core

The package's own changes. The verification rules have their own version (`RULES_VERSION`, stamped on every result)
and their own changelog, with the reason and held-out figures for each version: `rules-changelog.json`, also at
https://www.xyntherium.com/verify/changelog.

## 2.0.0 (2026-12-21)

Since 1.1.0 (the copy in the public repository on 2026-10-19, which was never published to npm).

**Breaking**
- **Default rules: 2.1.0 → 13.2.0.** The same input can get a different verdict. Two rule sets ship side by side as
  engine variants: `live` (13.2.0, the default, `DEFAULT_RULES_VARIANT`) and `next` (13.3.1, the candidate). Pass
  `{ variant: 'next' }` to `runEngine` for the candidate. On verify-bench v1.1, code only, 6 of 2,040 predictions changed
  from 2.1.0 to 13.2.0; most of the change since 2.1.0 is on the model path.
- **A new response status:** `status` can be `'incomplete'` (beside `'completed'`, `'partial'` and `'failed'`).
- **New failure reasons:** `possible_paraphrase` and `needs_review` (`FAILURE_REASONS`).

Code that handles every status or failure reason must handle the new values.

**Added**
- Rule variants and versions: `DEFAULT_RULES_VARIANT`, `DEFAULT_RULES_VERSION`, `RULES_VERSION_NEXT`,
  `RULES_VERSION_PREVIOUS`, `rulesNext`, `withRulesProfile`.
- Ledger hashes version 2 beside version 1: `LEDGER_DOMAIN_V2`, `entryHashV`, `payloadHashV`, `ledgerHashVersion`,
  `ledgerTextV2`, `payloadHashOfText`. Version 1 (`entryHash`, `payloadHash`) is unchanged: the same input gives the same
  hash as in 1.1.0.
- Long sources and requirements documents: `requirementIds`, `requirementUnits`, `requirementLabels`, `requirementAt`,
  `paragraphRange`, `locateWhole`, `nearTwins`, `ownDocumentNumbers`, `readOwnDocumentNumbers`, `citedLocators`,
  `pointerLabels`, `REQUIREMENT_ID_SOURCE`, `DOCUMENT_NUMBER_LABEL`.
- Claims in the answer's own words: `answerUnits`, `instructionList`, `instructionClause`, `leadInMatch`, `withLead`,
  `isAdvisory`, `ADVISORY_LABEL`, `splitCompoundParts`, `spliceIntoClaim`, `semicolonSegments`.
- Dropped and cut-off conditions: `droppedConditionIn`, `cutOffConditions`, `followingRestrictions`,
  `restatesRestriction`, `isRestrictionPhrase`, `exceptionCarried`, `narrowingWords`, `isVacuousQualifier`,
  `isUniversalPhrase`, `separateTail`, `siblingRequirements`.
- Candidate passages: `closeCandidates`, `CANDIDATE_MIN_COVERAGE`, `CANDIDATE_MIN_COVERAGE_WITH_VALUES`,
  `ANCHOR_REQ_BOOST`, `ANCHOR_SECTION_BOOST`, `passagesAgree`, `conflictingSourcesLine`, `NO_SUPPORT_WITH_PASSAGE`,
  `valueVerbatimSupport`, `supersededQuotes`, `sourceLocator`, `sourceName`.
- Text helpers: `foldCase`, `dropUnitSpaces`, `codesIn`, `lookalikeCodes`, `insideName`, `isCalendarDate`,
  `frequencyKey`, `polarityCount`, `idleHedge`, `isCounterfactualHedge`, `asSpan`, `usSpelling`, `tokenNet`,
  `uncoveredTokens`, and the reasons list
  `INCOMPLETE_REASONS`, `EXTERNAL_COMPARATIVE_NEXT`.

Nothing was removed, and no existing function's number of arguments changed. The response schema version is still
`2026-10-15`.
