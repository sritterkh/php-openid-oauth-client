<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

/**
 * The result of a security assessment.
 *
 * The score starts at 100; every finding rated "acceptable" costs 5 points, "weak" 15 and "insecure" 35. Any
 * insecure finding caps the overall rating at "insecure", so a single serious problem cannot be hidden by many
 * good settings.
 */
final class SecurityReport
{
    private const PENALTIES = ['acceptable' => 5, 'weak' => 15, 'insecure' => 35];

    public readonly int $score;
    public readonly SecurityRating $rating;

    /**
     * @param list<Finding> $findings
     */
    public function __construct(public readonly array $findings)
    {
        $score = 100;
        $hasInsecure = false;
        foreach ($findings as $finding) {
            $score -= self::PENALTIES[$finding->rating->value] ?? 0;
            $hasInsecure = $hasInsecure || $finding->rating === SecurityRating::Insecure;
        }

        $this->score = max(0, $score);
        $this->rating = $hasInsecure ? SecurityRating::Insecure : SecurityRating::fromScore($this->score);
    }

    /**
     * School-style grade for compact display: A (excellent) to F (insecure).
     */
    public function grade(): string
    {
        return match ($this->rating) {
            SecurityRating::Excellent => 'A',
            SecurityRating::Good => 'B',
            SecurityRating::Acceptable => 'C',
            SecurityRating::Weak => 'D',
            SecurityRating::Insecure => 'F',
        };
    }

    /**
     * Findings for a subject (exact match or prefix, e.g. "client" matches "client.authentication").
     *
     * @return list<Finding>
     */
    public function findingsFor(string $subject): array
    {
        return array_values(array_filter(
            $this->findings,
            static fn(Finding $finding): bool => $finding->subject === $subject || str_starts_with($finding->subject, $subject . '.'),
        ));
    }

    /**
     * Findings administrators should act on, worst first.
     *
     * @return list<Finding>
     */
    public function issues(): array
    {
        $issues = array_values(array_filter($this->findings, static fn(Finding $finding): bool => $finding->rating->needsAttention() || $finding->rating === SecurityRating::Acceptable));
        usort($issues, static fn(Finding $a, Finding $b): int => (self::PENALTIES[$b->rating->value] ?? 0) <=> (self::PENALTIES[$a->rating->value] ?? 0));

        return $issues;
    }

    /**
     * @return array{score: int, rating: string, grade: string, findings: list<array{id: string, rating: string, subject: string, message: string, recommendation: string|null, reference: string|null}>}
     */
    public function toArray(): array
    {
        return [
            'score' => $this->score,
            'rating' => $this->rating->value,
            'grade' => $this->grade(),
            'findings' => \array_map(static fn(Finding $finding): array => $finding->toArray(), $this->findings),
        ];
    }
}
