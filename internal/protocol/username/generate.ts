/**
 * Username Nickname Generation
 *
 * Generates random nicknames using adjective + animal word combinations.
 * Uses WebCrypto randomness with no external runtime dependency.
 */

import { generateRandomBytesSync } from '../../crypto/random';

const ADJECTIVES = [
  'amber', 'brisk', 'calm', 'clear', 'cobalt', 'copper', 'crisp', 'dapper',
  'eager', 'ember', 'faint', 'fleet', 'frosty', 'gentle', 'golden', 'grand',
  'happy', 'hardy', 'hazy', 'ivory', 'jade', 'jolly', 'keen', 'kind',
  'lively', 'lucid', 'lunar', 'maple', 'mellow', 'misty', 'mossy', 'nimble',
  'noble', 'ochre', 'olive', 'opal', 'pebble', 'plucky', 'quiet', 'rapid',
  'rosy', 'rustic', 'sable', 'sandy', 'scarlet', 'serene', 'silver', 'slate',
  'smooth', 'snowy', 'solar', 'spry', 'steady', 'stony', 'sunny', 'swift',
  'teal', 'tidy', 'timber', 'velvet', 'vivid', 'warm', 'willow', 'witty',
] as const;

const ANIMALS = [
  'alpaca', 'badger', 'beaver', 'bison', 'bobcat', 'canary', 'caribou', 'condor',
  'cougar', 'crane', 'curlew', 'deer', 'dingo', 'dolphin', 'eagle', 'egret',
  'ermine', 'falcon', 'ferret', 'finch', 'fox', 'gazelle', 'gecko', 'gibbon',
  'gopher', 'grouse', 'heron', 'ibex', 'iguana', 'impala', 'jackal', 'jaguar',
  'kestrel', 'kiwi', 'koala', 'lemur', 'linnet', 'lynx', 'magpie', 'marmot',
  'marten', 'meerkat', 'minnow', 'moose', 'narwhal', 'newt', 'ocelot', 'oriole',
  'osprey', 'otter', 'owl', 'panda', 'pelican', 'petrel', 'plover', 'puffin',
  'quail', 'rabbit', 'raven', 'robin', 'salmon', 'seal', 'sparrow', 'wren',
] as const;

/** Generates a random lowercase `adjective_animal` nickname. */
export function generateNickname(): string {
  const bytes = generateRandomBytesSync(2);
  const adjective = ADJECTIVES[bytes[0]! & 0x3f]!;
  const animal = ANIMALS[bytes[1]! & 0x3f]!;
  return `${adjective}_${animal}`;
}
