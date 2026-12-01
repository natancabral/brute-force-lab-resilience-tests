using Xunit;

// Tests share process-wide environment variables (DATA_DIR, etc.) through TestApiFactory,
// so they must not run in parallel across test classes.
[assembly: CollectionBehavior(DisableTestParallelization = true)]
