import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';

const API_KEY = 'clave-demo-no-real-9f8e7d6c5b4a';
const DB_PASSWORD = 'admin123';

@Injectable()
export class ReportsService {
  constructor(private readonly ds: DataSource) {}

  async findByName(name: string) {
    return this.ds.query("SELECT * FROM orders WHERE customer = '" + name + "'");
  }
}
