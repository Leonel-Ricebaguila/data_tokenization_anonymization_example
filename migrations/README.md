# Database Migrations

This directory contains database migrations managed by Flask-Migrate.

## Initial Setup

If this is the first time setting up the database:

```bash
flask db init
flask db migrate -m "Initial migration"
flask db upgrade
```

## Creating New Migrations

After making changes to models:

```bash
flask db migrate -m "Description of changes"
flask db upgrade
```

## Applying Migrations

To apply migrations to your database:

```bash
flask db upgrade
```

## Rolling Back

To roll back to a previous migration:

```bash
flask db downgrade
```

For more information, see the [Flask-Migrate documentation](https://flask-migrate.readthedocs.io/).

