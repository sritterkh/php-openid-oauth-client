<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

/**
 * One observation of a security assessment, positive or negative.
 *
 * The {@see $id} is stable and can be used as translation key; {@see $subject} names the configuration setting or
 * server property concerned, so user interfaces can show the finding next to the corresponding form field.
 */
final class Finding
{
    public function __construct(
        public readonly string $id,
        public readonly SecurityRating $rating,
        public readonly string $subject,
        public readonly string $message,
        public readonly ?string $recommendation = null,
        public readonly ?string $reference = null,
    ) {}

    /**
     * @return array{id: string, rating: string, subject: string, message: string, recommendation: string|null, reference: string|null}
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
        ];
    }
}
