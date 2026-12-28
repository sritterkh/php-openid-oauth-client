<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

/**
 * One observation of a security assessment, positive or negative.
 *
 * The {@see $id} identifies the observation; {@see $subject} names the configuration setting or server property
 * concerned, so user interfaces can show the finding next to the corresponding form field.
 *
 * {@see $message} and {@see $recommendation} are English. For translations, {@see messageKey()} and
 * {@see recommendationKey()} are stable keys of the texts, and {@see $parameters} holds the values inserted into them
 * in order (the "%s" placeholders of the English texts), e.g. the key "client_authentication" with the parameter
 * "client_secret_jwt" for 'The client authenticates with "client_secret_jwt".'.
 */
final class Finding
{
    /**
     * @param list<string> $parameters        values in the message (and recommendation), in order
     * @param string|null  $messageKey        key of the message text; default: the ID
     * @param string|null  $recommendationKey key of the recommendation text; default: the message key
     */
    public function __construct(
        public readonly string $id,
        public readonly SecurityRating $rating,
        public readonly string $subject,
        public readonly string $message,
        public readonly ?string $recommendation = null,
        public readonly ?string $reference = null,
        public readonly array $parameters = [],
        private readonly ?string $messageKey = null,
        private readonly ?string $recommendationKey = null,
    ) {}

    public function messageKey(): string
    {
        return $this->messageKey ?? $this->id;
    }

    /**
     * Null if there is no recommendation.
     */
    public function recommendationKey(): ?string
    {
        return $this->recommendation === null ? null : $this->recommendationKey ?? $this->messageKey();
    }

    /**
     * @return array{id: string, rating: string, subject: string, message: string, recommendation: string|null, reference: string|null, parameters: list<string>, message_key: string, recommendation_key: string|null}
     */
    public function toArray(): array
    {
        return [
            'id' => $this->id,
            'rating' => $this->rating->value,
            'subject' => $this->subject,
            'message' => $this->message,
            'recommendation' => $this->recommendation,
            'reference' => $this->reference,
            'parameters' => $this->parameters,
            'message_key' => $this->messageKey(),
            'recommendation_key' => $this->recommendationKey(),
        ];
    }
}
