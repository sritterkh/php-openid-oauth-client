<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Bearer;

use Psr\Http\Message\ResponseInterface;

/**
 * Parser for WWW-Authenticate headers (RFC 9110, section 11.6.1), which may contain several challenges, each with
 * either a token68 or a comma-separated list of auth-params with token or quoted-string values.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class WwwAuthenticate
{
    private const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
    private const TOKEN68 = '[A-Za-z0-9._~+\/-]+=*';

    private function __construct() {}

    /**
     * @return list<Challenge>
     */
    public static function fromResponse(ResponseInterface $response): array
    {
        return self::parse(implode(', ', $response->getHeader('WWW-Authenticate')));
    }

    /**
     * Parses a header value. Malformed trailing input is ignored; everything before it is returned.
     *
     * @return list<Challenge>
     */
    public static function parse(string $header): array
    {
        $challenges = [];
        $position = 0;
        $length = \strlen($header);

        while ($position < $length) {
            $position += strspn($header, " \t,", $position);
            if (preg_match('/\G(' . self::TOKEN . ')/', $header, $match, 0, $position) !== 1) {
                break;
            }
            $scheme = $match[1];
            $position += \strlen($match[0]);
            $position += strspn($header, " \t", $position);

            $parameters = [];
            while (preg_match('/\G(' . self::TOKEN . ')[ \t]*=[ \t]*(?:"((?:[^"\\\\]|\\\\.)*)"|(' . self::TOKEN . '))/', $header, $match, 0, $position) === 1) {
                $parameters[strtolower($match[1])] = $match[3]
                    ?? (string) preg_replace('/\\\\(.)/s', '$1', $match[2] ?? '');
                $position += \strlen($match[0]);

                // A comma followed by another auth-param continues the list; otherwise a new challenge may follow.
                if (preg_match('/\G[ \t]*,[ \t]*(?=' . self::TOKEN . '[ \t]*=[ \t]*(?:"|' . self::TOKEN . '))/', $header, $separator, 0, $position) !== 1) {
                    break;
                }
                $position += \strlen($separator[0]);
            }

            $token68 = null;
            if ($parameters === [] && preg_match('/\G(' . self::TOKEN68 . ')[ \t]*(?=,|$)/', $header, $match, 0, $position) === 1) {
                $token68 = $match[1];
                $position += \strlen($match[0]);
            }

            $challenges[] = new Challenge($scheme, $parameters, $token68);

            // Challenges are separated by commas; anything else means the rest of the header is malformed.
            $position += strspn($header, " \t", $position);
            if ($position < $length && $header[$position] !== ',') {
                break;
            }
        }

        return $challenges;
    }
}
