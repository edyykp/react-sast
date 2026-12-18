// Summary written by scripts/sonar.sh from the SonarQube Community Edition web API.
export interface SonarSummary {
  vulnerabilities: number;
  hotspots: number;
  bugs: number;
  smells: number;
  // 1.0 = A ... 5.0 = E
  securityRating: string;
  ncloc: number;
}

export const sonarGrade = (rating: string | undefined): string =>
  rating === undefined ? 'n/a' : (['A', 'B', 'C', 'D', 'E'][Math.round(Number(rating)) - 1] ?? 'n/a');
