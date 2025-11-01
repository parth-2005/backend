const errorHandler = (err, req, res, next) => {
  console.error(err);
  if (res.headersSent) return next(err);
  res.status(500).json({ message: err.message || 'internal error' });
};

module.exports = { errorHandler };
