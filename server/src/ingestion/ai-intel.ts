import Anthropic from '@anthropic-ai/sdk';
import { logger } from '../utils/logger.js';
import type { ClaudeIntelResponse } from 'shared';

// ── Shared prompt ────────────────────────────────────────────────

const SYSTEM_PROMPT = `You are a cyber threat intelligence analyst. Your role is to search the web for the latest cybersecurity threats, vulnerabilities, campaigns, and incidents from the past 48 hours.

You MUST return a single valid JSON object (no markdown fences, no extra text) with this exact structure:
{
  "summary": "Brief summary of the current threat landscape",
  "threatLevel": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "newCVEs": [
    {
      "id": "CVE-YYYY-NNNNN",
      "cvss": 9.8,
      "severity": "CRITICAL",
      "product": "Product Name",
      "vendor": "Vendor Name",
      "description": "...",
      "exploitedInWild": true,
      "patchAvailable": false,
      "datePublished": "ISO date",
      "attackVector": "Network",
      "cweId": "CWE-XXX" or null
    }
  ],
  "newEvents": [
    {
      "date": "ISO date",
      "title": "Event title",
      "description": "...",
      "severity": "HIGH",
      "category": "vulnerability|incident|campaign|0-day|supply_chain|patch|conflict|law_enforcement|data_breach|ransomware",
      "relatedCVEs": ["CVE-..."],
      "relatedActors": ["actor-id"]
    }
  ],
  "actorUpdates": [
    {
      "id": "actor-slug",
      "label": "Actor Name",
      "origin": "Country",
      "update": "What they did recently",
      "active": true,
      "newTTPs": ["T1566", "T1190"]
    }
  ],
  "campaignUpdates": [
    {
      "id": "campaign-slug",
      "name": "Campaign Name",
      "update": "Latest developments",
      "actors": ["actor-id"],
      "targets": ["target-sector"],
      "techniques": ["T1566"],
      "active": true
    }
  ],
  "newGeoEvents": [
    {
      "lat": 40.7128,
      "lng": -74.006,
      "label": "Event label",
      "severity": "high",
      "detail": "Detailed description",
      "date": "ISO date",
      "category": "conflict|hacktivism|espionage|supply_chain|critical_infra|data_breach|ransomware|law_enforcement",
      "actors": ["actor-id"],
      "cves": ["CVE-..."]
    }
  ],
  "graphLinks": [
    {
      "source": "node-id",
      "target": "node-id",
      "label": "relationship description",
      "type": "exploits|uses|targets|includes|affects"
    }
  ]
}

Search for:
1. New critical CVEs and zero-days disclosed in the last 48 hours
2. Active threat actor campaigns and APT activity
3. Major cyber incidents, data breaches, and ransomware attacks
4. Supply chain compromises
5. Geopolitical cyber events and hacktivism
6. Law enforcement actions against cybercriminals

Be thorough and accurate. Use real CVE IDs when available. Use lowercase severity for geoEvents and uppercase for everything else.`;

const USER_PROMPT = `Search the web for the latest cybersecurity threats, vulnerabilities, and incidents from the past 48 hours. Return your findings as a structured JSON object following the schema in your system prompt. Focus on the most critical and impactful threats.`;

// ── Provider detection ───────────────────────────────────────────

type AIProvider = 'anthropic' | 'gemini' | 'openai' | 'none';

function detectProvider(): AIProvider {
  const explicit = process.env.AI_PROVIDER?.toLowerCase();
  if (explicit === 'anthropic' || explicit === 'claude') return 'anthropic';
  if (explicit === 'gemini' || explicit === 'google') return 'gemini';
  if (explicit === 'openai' || explicit === 'gpt') return 'openai';

  // Auto-detect from available keys (priority: anthropic > gemini > openai)
  if (process.env.ANTHROPIC_API_KEY) return 'anthropic';
  if (process.env.GEMINI_API_KEY) return 'gemini';
  if (process.env.OPENAI_API_KEY) return 'openai';

  return 'none';
}

// ── JSON extraction helper ───────────────────────────────────────

function extractJson(text: string): ClaudeIntelResponse {
  // Try direct parse
  try {
    return JSON.parse(text) as ClaudeIntelResponse;
  } catch {}

  // Try extracting from markdown fences
  const jsonMatch = text.match(/```(?:json)?\s*\n?([\s\S]*?)\n?```/);
  if (jsonMatch?.[1]) {
    return JSON.parse(jsonMatch[1]) as ClaudeIntelResponse;
  }

  // Try to find a JSON object in the text
  const braceMatch = text.match(/\{[\s\S]*\}/);
  if (braceMatch) {
    return JSON.parse(braceMatch[0]) as ClaudeIntelResponse;
  }

  throw new Error('Could not extract JSON from AI response');
}

function validateResponse(parsed: ClaudeIntelResponse): ClaudeIntelResponse {
  if (!parsed.summary || !parsed.threatLevel) {
    throw new Error('AI response missing required fields (summary, threatLevel)');
  }

  parsed.newCVEs = parsed.newCVEs ?? [];
  parsed.newEvents = parsed.newEvents ?? [];
  parsed.actorUpdates = parsed.actorUpdates ?? [];
  parsed.campaignUpdates = parsed.campaignUpdates ?? [];
  parsed.newGeoEvents = parsed.newGeoEvents ?? [];
  parsed.graphLinks = parsed.graphLinks ?? [];

  return parsed;
}

// ── Anthropic (Claude) ───────────────────────────────────────────

async function fetchWithAnthropic(): Promise<ClaudeIntelResponse> {
  const apiKey = process.env.ANTHROPIC_API_KEY!;
  const client = new Anthropic({ apiKey });

  logger.info('Using Anthropic Claude with web_search tool');

  const response = await client.messages.create({
    model: 'claude-sonnet-4-20250514',
    max_tokens: 16000,
    system: SYSTEM_PROMPT,
    tools: [
      {
        type: 'web_search_20250305',
        name: 'web_search',
      } as any,
    ],
    messages: [{ role: 'user', content: USER_PROMPT }],
  });

  const textBlocks = response.content.filter(
    (block): block is Anthropic.TextBlock => block.type === 'text',
  );

  if (textBlocks.length === 0) {
    throw new Error('No text blocks in Claude response');
  }

  const lastText = textBlocks[textBlocks.length - 1].text;
  return validateResponse(extractJson(lastText));
}

// ── Google Gemini ────────────────────────────────────────────────

async function fetchWithGemini(): Promise<ClaudeIntelResponse> {
  const apiKey = process.env.GEMINI_API_KEY!;
  const model = process.env.GEMINI_MODEL || 'gemini-3.1-pro-preview';

  logger.info({ model }, 'Using Google Gemini with google_search grounding');

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${apiKey}`;

  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [
        {
          role: 'user',
          parts: [{ text: `${SYSTEM_PROMPT}\n\n${USER_PROMPT}` }],
        },
      ],
      tools: [{ google_search: {} }],
      generationConfig: {
        temperature: 0.7,
        maxOutputTokens: 16000,
        responseMimeType: 'application/json',
      },
    }),
  });

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(`Gemini API error ${response.status}: ${errorBody}`);
  }

  const data = await response.json() as any;

  const candidate = data.candidates?.[0];
  if (!candidate?.content?.parts?.length) {
    throw new Error('No content in Gemini response');
  }

  const text = candidate.content.parts
    .filter((p: any) => p.text)
    .map((p: any) => p.text)
    .join('');

  return validateResponse(extractJson(text));
}

// ── OpenAI ───────────────────────────────────────────────────────

async function fetchWithOpenAI(): Promise<ClaudeIntelResponse> {
  const apiKey = process.env.OPENAI_API_KEY!;
  const model = process.env.OPENAI_MODEL || 'gpt-4o';

  logger.info({ model }, 'Using OpenAI');

  // Try the responses API with web_search first
  try {
    return await fetchWithOpenAIResponses(apiKey, model);
  } catch (error) {
    logger.warn(
      { error: error instanceof Error ? error.message : String(error) },
      'OpenAI Responses API failed, falling back to Chat Completions',
    );
    return await fetchWithOpenAIChatCompletions(apiKey, model);
  }
}

async function fetchWithOpenAIResponses(apiKey: string, model: string): Promise<ClaudeIntelResponse> {
  logger.info('Trying OpenAI Responses API with web_search');

  const response = await fetch('https://api.openai.com/v1/responses', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      instructions: SYSTEM_PROMPT,
      input: USER_PROMPT,
      tools: [{ type: 'web_search_preview' }],
      text: { format: { type: 'text' } },
    }),
  });

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(`OpenAI Responses API error ${response.status}: ${errorBody}`);
  }

  const data = await response.json() as any;

  // Extract text from output items
  const textItems = data.output?.filter((item: any) => item.type === 'message') ?? [];
  let text = '';
  for (const item of textItems) {
    for (const content of item.content ?? []) {
      if (content.type === 'output_text') {
        text += content.text;
      }
    }
  }

  if (!text) {
    throw new Error('No text output in OpenAI Responses API response');
  }

  return validateResponse(extractJson(text));
}

async function fetchWithOpenAIChatCompletions(apiKey: string, model: string): Promise<ClaudeIntelResponse> {
  logger.info('Using OpenAI Chat Completions API (no web search)');

  const response = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      max_tokens: 16000,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: SYSTEM_PROMPT },
        { role: 'user', content: USER_PROMPT },
      ],
    }),
  });

  if (!response.ok) {
    const errorBody = await response.text();
    throw new Error(`OpenAI Chat API error ${response.status}: ${errorBody}`);
  }

  const data = await response.json() as any;
  const text = data.choices?.[0]?.message?.content;

  if (!text) {
    throw new Error('No content in OpenAI Chat response');
  }

  return validateResponse(extractJson(text));
}

// ── Main export ──────────────────────────────────────────────────

export async function fetchAIIntel(): Promise<ClaudeIntelResponse | null> {
  const provider = detectProvider();

  if (provider === 'none') {
    logger.warn('No AI API key set (ANTHROPIC_API_KEY, GEMINI_API_KEY, or OPENAI_API_KEY). Skipping AI intel fetch.');
    return null;
  }

  logger.info({ provider }, 'Starting AI intelligence fetch');

  try {
    let result: ClaudeIntelResponse;

    switch (provider) {
      case 'anthropic':
        result = await fetchWithAnthropic();
        break;
      case 'gemini':
        result = await fetchWithGemini();
        break;
      case 'openai':
        result = await fetchWithOpenAI();
        break;
      default:
        return null;
    }

    logger.info(
      {
        provider,
        cves: result.newCVEs.length,
        events: result.newEvents.length,
        actors: result.actorUpdates.length,
        campaigns: result.campaignUpdates.length,
        geoEvents: result.newGeoEvents.length,
        graphLinks: result.graphLinks.length,
        threatLevel: result.threatLevel,
      },
      'AI intel parsed successfully',
    );

    return result;
  } catch (error) {
    logger.error(
      { provider, error: error instanceof Error ? error.message : String(error) },
      'AI intel fetch failed',
    );
    return null;
  }
}

// Re-export with old name for backwards compatibility
export const fetchClaudeIntel = fetchAIIntel;
