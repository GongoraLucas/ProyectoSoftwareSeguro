import { Column, CreateDateColumn, Entity, JoinColumn, ManyToOne, OneToMany, PrimaryColumn, PrimaryGeneratedColumn } from 'typeorm';

@Entity('users')
export class User {
  @PrimaryGeneratedColumn('uuid') id!: string;
  @Column() email!: string;
  @Column({ name: 'full_name' }) fullName!: string;
  // select:false -> el hash no sale en consultas normales
  @Column({ name: 'password_hash', select: false }) passwordHash!: string;
  @Column() active!: boolean;
  @Column({ name: 'failed_attempts' }) failedAttempts!: number;
  @Column({ name: 'locked_until', type: 'timestamptz', nullable: true }) lockedUntil!: Date | null;
  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' }) createdAt!: Date;
  @OneToMany(() => UserRole, (r) => r.user, { eager: true }) roles!: UserRole[];
}

@Entity('user_roles')
export class UserRole {
  @PrimaryColumn({ name: 'user_id', type: 'uuid' }) userId!: string;
  @PrimaryColumn({ name: 'role_code', type: 'varchar' }) roleCode!: string;
  @ManyToOne(() => User, (u) => u.roles) @JoinColumn({ name: 'user_id' }) user!: User;
}
