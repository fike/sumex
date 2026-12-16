export interface Api {
  id: string;
}
export function greet(name: string): string {
  return `hi ${name}`;
}
