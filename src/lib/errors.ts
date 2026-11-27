export class AppError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: unknown,
  ) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const isAppError = (error: unknown): error is AppError => {
  return error instanceof AppError;
};

export type BackupCodecFailureCode = "invalid_backup" | "backup_too_large";

/** Raised by the hand-written protobuf/gzip codec; mapped to AppError by services. */
export class BackupCodecError extends Error {
  readonly code: BackupCodecFailureCode;

  constructor(code: BackupCodecFailureCode, message: string) {
    super(message);
    this.name = "BackupCodecError";
    this.code = code;
  }
}

export const isBackupCodecError = (
  error: unknown,
): error is BackupCodecError => error instanceof BackupCodecError;
