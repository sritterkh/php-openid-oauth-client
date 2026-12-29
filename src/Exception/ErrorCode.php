<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

/**
 * Stable, machine-readable error codes. The values are part of the backward compatibility promise.
 *
 * Integrations use them, for example, as translation keys for user-facing messages.
 */
enum ErrorCode: string
{
    case ConfigurationInvalid = 'configuration.invalid';
    case ProfileViolation = 'configuration.profile_violation';
    case ProviderIncompatible = 'provider.incompatible';
    case MetadataInvalid = 'provider.metadata_invalid';

    case AccessDenied = 'protocol.access_denied';
    case InteractionRequired = 'protocol.interaction_required';
    case InvalidGrant = 'protocol.invalid_grant';
    case InvalidClient = 'protocol.invalid_client';
    case ProtocolError = 'protocol.error';

    case IssuerMismatch = 'security.issuer_mismatch';
    case InvalidResponse = 'security.invalid_response';
    case InvalidIdToken = 'security.invalid_id_token';
    case InvalidUserInfo = 'security.invalid_userinfo';
    case InvalidLogoutToken = 'security.invalid_logout_token';
    case InvalidAccessToken = 'security.invalid_access_token';
    case AuthenticationRequirementNotMet = 'security.authentication_requirement_not_met';

    case TransactionNotFound = 'transaction.not_found';
    case TransactionExpired = 'transaction.expired';

    case TransportFailure = 'transport.failure';
    case UnexpectedResponse = 'transport.unexpected_response';
}
