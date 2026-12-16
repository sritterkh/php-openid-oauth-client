<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jar;

use DateTimeImmutable;

/**
 * Makes a request object available at a URL of the client, for passing it by reference ("request_uri",
 * RFC 9101, section 5.2). The authorization server fetches it from there.
 */
interface RequestObjectPublisher
{
    /**
     * @param string            $requestObject the signed request object
     * @param DateTimeImmutable $expiresAt     when the request object expires; it need not be served longer
     *
     * @return string the absolute https URL; it must contain enough entropy not to be guessable (section 5.2)
     */
    public function publish(string $requestObject, DateTimeImmutable $expiresAt): string;
}
