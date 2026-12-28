<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Security\Check\ClientAuthenticationCheck;
use Sritterkh\OAuth\Security\Check\ProfileCheck;
use Sritterkh\OAuth\Security\Check\ProtocolCheck;
use Sritterkh\OAuth\Security\Check\ServerFeatureCheck;
use Sritterkh\OAuth\Security\Check\TransportCheck;

/**
 * Rates the security of a client configuration and, if known, its authorization server and negotiated options.
 *
 * Integrations use it to guide administrators: show the grade, list {@see SecurityReport::issues()} and attach
 * findings to form fields via {@see Finding::$subject}. Add checks with {@see withCheck()}, e.g. for OpenID Connect.
 */
final class SecurityScorer
{
    /** @var list<SecurityCheck> */
    private readonly array $checks;

    public function __construct(SecurityCheck ...$checks)
    {
        $this->checks = $checks === [] ? self::defaultChecks() : array_values($checks);
    }

    /**
     * @return list<SecurityCheck>
     */
    public static function defaultChecks(): array
    {
        return [new ProfileCheck(), new TransportCheck(), new ClientAuthenticationCheck(), new ProtocolCheck(), new ServerFeatureCheck()];
    }

    public function withCheck(SecurityCheck ...$checks): self
    {
        return new self(...[...$this->checks, ...$checks]);
    }

    public function assess(AssessmentSubject $subject): SecurityReport
    {
        $findings = [];
        foreach ($this->checks as $check) {
            foreach ($check->assess($subject) as $finding) {
                $findings[] = $finding;
            }
        }

        return new SecurityReport($findings);
    }

    /**
     * Assesses only the configuration, without contacting the server.
     */
    public function assessConfiguration(ClientConfiguration $configuration): SecurityReport
    {
        return $this->assess(new AssessmentSubject($configuration));
    }

    /**
     * Assesses a client including discovered metadata and negotiated options. If the server cannot be reached or is
     * incompatible, this is reported as an insecure finding instead of an exception.
     */
    public function assessClient(ClientContext $context): SecurityReport
    {
        try {
            $subject = new AssessmentSubject($context->configuration, $context->metadata(), $context->negotiated(), $context->environment->keys);
        } catch (OAuthException $e) {
            $report = $this->assess(new AssessmentSubject($context->configuration, null, null, $context->environment->keys));

            return new SecurityReport([
                new Finding('server.unusable', SecurityRating::Insecure, 'server', 'The authorization server cannot be used: ' . $e->getMessage(), 'Check the issuer and the server configuration.', parameters: [$e->getMessage()]),
                ...$report->findings,
            ]);
        }

        return $this->assess($subject);
    }
}
