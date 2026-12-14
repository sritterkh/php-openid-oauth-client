<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

/**
 * A response failed a security-relevant validation. Details are only meant for logs; the user sees a generic message.
 */
abstract class SecurityValidationException extends AbstractAuthwerkException {}
