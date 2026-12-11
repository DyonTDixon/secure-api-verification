import os

from flask import Flask, jsonify

from app.db import close_db, init_db
from app.routes import api


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.environ.get("NOTES_DB_PATH", "notes.db"),
        JWT_SECRET_KEY=os.environ.get("JWT_SECRET_KEY"),
    )

    if test_config is not None:
        app.config.update(test_config)

    if not app.config.get("JWT_SECRET_KEY"):
        raise RuntimeError("JWT_SECRET_KEY must be set in environment or config")

    app.register_blueprint(api)
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({"error": "Resource not found"}), 404

    @app.errorhandler(405)
    def method_not_allowed(_err):
        return jsonify({"error": "Method not allowed"}), 405

    @app.errorhandler(500)
    def internal_error(_err):
        return jsonify({"error": "Internal server error"}), 500

    return app
