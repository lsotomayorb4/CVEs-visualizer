import Anthropic from '@anthropic-ai/sdk';
import { logger } from '../utils/logger.js';
import type { ClaudeIntelResponse } from 'shared';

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

export async function fetchClaudeIntel(): Promise<ClaudeIntelResponse | null> {
  const apiKey = process.env.ANTHROPIC_API_KEY;

  if (!apiKey) {
    logger.warn('ANTHROPIC_API_KEY not set, skipping Claude intel fetch');
    return null;
  }

  logger.info('Starting Claude intelligence fetch with web search');

  try {
    const client = new Anthropic({ apiKey });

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
      messages: [
        {
          role: 'user',
          content: USER_PROMPT,
        },
      ],
    });

    logger.debug(
      { stopReason: response.stop_reason, contentBlocks: response.content.length },
      'Claude response received',
    );

    // Extract JSON from the last text block in the response
    const textBlocks = response.content.filter(
      (block): block is Anthropic.TextBlock => block.type === 'text',
    );

    if (textBlocks.length === 0) {
      logger.error('No text blocks in Claude response');
      return null;
    }

    const lastText = textBlocks[textBlocks.length - 1].text;

    // Try to parse the JSON directly first, then try extracting from markdown fences
    let parsed: ClaudeIntelResponse;
    try {
      parsed = JSON.parse(lastText) as ClaudeIntelResponse;
    } catch {
      // Try to extract JSON from markdown code fences
      const jsonMatch = lastText.match(/```(?:json)?\s*\n?([\s\S]*?)\n?```/);
      if (jsonMatch?.[1]) {
        parsed = JSON.parse(jsonMatch[1]) as ClaudeIntelResponse;
      } else {
        // Try to find a JSON object in the text
        const braceMatch = lastText.match(/\{[\s\S]*\}/);
        if (braceMatch) {
          parsed = JSON.parse(braceMatch[0]) as ClaudeIntelResponse;
        } else {
          logger.error('Could not extract JSON from Claude response');
          return null;
        }
      }
    }

    // Validate required fields
    if (!parsed.summary || !parsed.threatLevel) {
      logger.error('Claude response missing required fields (summary, threatLevel)');
      return null;
    }

    // Ensure arrays exist with defaults
    parsed.newCVEs = parsed.newCVEs ?? [];
    parsed.newEvents = parsed.newEvents ?? [];
    parsed.actorUpdates = parsed.actorUpdates ?? [];
    parsed.campaignUpdates = parsed.campaignUpdates ?? [];
    parsed.newGeoEvents = parsed.newGeoEvents ?? [];
    parsed.graphLinks = parsed.graphLinks ?? [];

    logger.info(
      {
        cves: parsed.newCVEs.length,
        events: parsed.newEvents.length,
        actors: parsed.actorUpdates.length,
        campaigns: parsed.campaignUpdates.length,
        geoEvents: parsed.newGeoEvents.length,
        graphLinks: parsed.graphLinks.length,
        threatLevel: parsed.threatLevel,
      },
      'Claude intel parsed successfully',
    );

    return parsed;
  } catch (error) {
    logger.error(
      { error: error instanceof Error ? error.message : String(error) },
      'Claude intel fetch failed',
    );
    return null;
  }
}
