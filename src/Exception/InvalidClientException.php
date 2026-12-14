<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

/**
 * Client authentication failed or the client is not authorized for the grant. Usually a configuration error.
 */
final class InvalidClientException extends ProtocolErrorException {}
