export interface MatdEvent {
  id: number;
  agent: string;
  kind: string;
  parents: number[];
  clock: Record<string, number>;
  payload: unknown;
}

export interface MatdRecording {
  hash: string;
  status: number;
  body: unknown;
}

export interface MatdSession {
  events: MatdEvent[];
  recordings: MatdRecording[];
  coverage: { channel: string; status: string }[];
  confidence: number;
  source: string;
}
