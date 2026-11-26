/**
 * Citation Readiness & First-100-Words Answer Density Evaluator (TypeScript Core Module — GEO-Audit v2).
 */

import {
  evaluateFirst100Words,
  evaluateCitationReadiness,
} from '../../../core/citation_readiness.mjs';

export interface First100WordsReport {
  wordCountEvaluated: number;
  openingSnippet: string;
  hasEnoughOpeningWords: boolean;
  hasDirectAnswerVerb: boolean;
  hasFactualOrNumericSignal: boolean;
  brandTokenPresent: boolean;
  score: number;
}

export interface CitationReadinessReport {
  overallCitationScore: number;
  first100Words: First100WordsReport;
  jsonLd: {
    validCount: number;
    invalidCount: number;
    detectedTypes: string[];
    matchedCoreSchemas: string[];
    score: number;
  };
  secondaryLlmsCheck: {
    status: number;
    exists: boolean;
    valid: boolean;
    soft404HtmlTrap: boolean;
    robotsLlmsContradiction: boolean;
    contradictionDetail: string | null;
    linkCount: number;
    issues: string[];
  };
}

export { evaluateFirst100Words, evaluateCitationReadiness };
